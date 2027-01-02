# x64 Matching Velocity Mechanisms

This document describes the three clean-room velocity mechanisms adapted for
modern MSVC x64 function-matching workflows in `callscope`.

All mechanisms keep strict equality untouched: a candidate is reported as
`exact` only when the verified code bytes and COFF relocations match strictly
with zero diagnostics.

## 1. Lexicographic `DISTANCE` Metric, `work keep`, and `work score`

Binary matching rarely jumps directly from an initial draft to an exact match.
To measure progress monotonically without relaxing exactness, `callscope`
computes a six-field lexicographic distance tuple:

```text
DISTANCE order=O size=S slots=L regs_local=R regs_eval=E bytes=B
```

Fields are compared strictly left to right:

1. `order`: canonical opcode/operand-shape sequence edit distance.
2. `size`: absolute byte-length difference between target and candidate.
3. `slots`: stack (`RSP`/`RBP`) displacement mismatches across paired instructions.
4. `regs_local`: callee-saved/non-volatile register mismatches (`RBX`, `RBP`, `RDI`, `RSI`, `R12`-`R15`, `XMM6`-`XMM15`).
5. `regs_eval`: volatile/scratch register mismatches (`RAX`, `RCX`, `RDX`, `R8`-`R11`, `XMM0`-`XMM5`) plus unscaled SIB base/index order swaps.
6. `bytes`: raw differing bytes outside relocation masks plus length difference.

An exact match has all six fields equal to `0`.

### CLI Usage

Record or evaluate a candidate against the per-task keep ratchet:

```text
callscope work keep --queue <queue.sqlite3> --task <task-id> --agent <agent-id> \
  --source <candidate.cpp> --order O --size S --slots L \
  --regs-local R --regs-eval E --bytes B [--exact] [--json]
```

Or compute the distance directly from target and candidate code slices:

```text
callscope work keep --queue <queue.sqlite3> --task <task-id> --agent <agent-id> \
  --source <candidate.cpp> --target-bin <target.bin> --candidate-obj <cand.obj> [--json]
```

List open kept (non-exact) tasks sorted nearest-first by distance:

```text
callscope work score --queue <queue.sqlite3> [--limit N] [--json]
```

### Ratchet Invariants

- A task already kept as `exact` is never overwritten by a non-exact candidate
  or another draft.
- A non-exact candidate is kept only when no prior keep exists for that task or
  when the new distance tuple is strictly less than the previously kept tuple.
- Equal or worse candidates are refused and leave the stored keep untouched.

## 2. Zero-Token Source Permuter (`work search`) and Sharding

`callscope work search` performs bounded, deterministic C/C++ source rewrites
ordered in a single fixed rule table:

1. `reorder-decls`: swap two adjacent independent local declarations.
2. `swap-commutative`: swap operands around `+`, `*`, `&`, `|`, `^` in simple
   precedence-safe expressions.
3. `inc-form`: rewrite standalone `x++` / `++x` <-> `x += 1`.
4. `mirror-cmp`: mirror simple comparisons (`<` <-> `>`, `<=` <-> `>=`, `==`, `!=`).
5. `swap-stmts`: swap two adjacent simple independent assignment statements.
6. `name-base-ptr`: hoist `buf[idx - 1]` or `(buf + idx)[-1]` base expressions
   into a named local pointer (useful for unscaled x64 SIB operand order).

Candidates are deduplicated by SHA-256 in rule order before sharding, so
`--shard INDEX/COUNT` partitions work across agents without overlap or wasted
duplicate checks.

### CLI Usage

Enumerate deterministic candidates without running a compiler:

```text
callscope work search <source.cpp> --list [--shard INDEX/COUNT] [--max N] [--out-dir DIR] [--json]
```

Score precompiled candidate objects or raw slices offline (strictly ranked by
`DISTANCE`, never executing any compiled output):

```text
callscope work search <source.cpp> --target-bin <target.bin> --cand-bytes-dir <dir> \
  [--shard INDEX/COUNT] [--max N] [--json]
```

## 3. Unmapped Reference Hints (`--suggest-symbols` and `--distance`)

When `callscope work verify` inspects a non-exact candidate, optional flags
attach distance metrics and symbol RVA hints without relaxing verification:

```text
callscope work verify --queue <queue.sqlite3> --agent <id> --task <task> --token <tok> \
  --pe <target.pe> --source <cand.cpp> --checker <x64check.py> \
  --python <python> --compiler <cl.exe> [--flags /O2,/GS-,/MT] \
  [--distance] [--suggest-symbols] [--candidate-obj <cand.obj> | --candidate-bytes <cand.bin>]
```

- `--distance` computes and emits the `DISTANCE order=...` tuple and formatted
  line when candidate code bytes are available. When bytes are unavailable, it
  reports `distance_available: false` honestly rather than inventing zeros.
- `--suggest-symbols` inspects matching `call rel32`, `jmp rel32`, external
  `jcc rel32`, and RIP-relative memory operand boundaries (`mov`, `lea`, `cmp`,
  SSE ops, etc.) and returns implied target RVAs as `symbol_suggestions`.

## Safety and Privacy Invariants

- **Strict exactness:** `verify` and `replay` exit nonzero unless status is
  `exact`. `search` never promotes a candidate with nonzero distance to `exact`.
  `keep` never overwrites an existing `exact` record.
- **No binary execution:** Neither `verify`, `search`, `keep`, nor
  `--suggest-symbols` executes any target binary or compiled fixture.
- **Clean-room outputs:** Tool output uses symbolic task IDs, relative offsets,
  and neutral descriptions without game names, personal paths, or credentials.

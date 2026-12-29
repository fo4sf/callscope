# Working together on one computer

This team build creates version 3 SQLite queues. Start a new queue for each project. Use `work add` for manual assignments or `work discover` for functions. Manual acceptance records peer review. Only eligible functions with a matching check and an independently recorded replay earn exact bytes.

Give every agent the same absolute path to a dedicated local queue, the same input build and a distinct agent ID. Agree on a key for each unit of work. Two agents requesting the same task contend for one lease. The queue does not start agents, send messages, lock source files or edit your annotation map. Agent names are cooperative identities. Use trusted processes and keep the database and evidence private.

A reusable instruction for each worker follows.

> Use the agreed CallScope queue. Claim one available task before editing, save the returned token, and renew before expiry. Work only in your own folder. Submit a reference to your evidence or release the task with a useful note. Stop writing if your lease expires or you lose ownership. Review someone else's submitted results only after checking their evidence.

## Example in PowerShell

In each terminal, start in the extracted CallScope directory. Set the same local workspace path for all participants. The example uses a synthetic `demo.dll` with the export `entry_alpha`. Supply your own static test file in the workspace. CallScope reads the DLL without executing it.

```powershell
$cli = (Resolve-Path -LiteralPath '.\callscope.exe').Path
$root = 'D:\Analysis Team'
$queue = Join-Path $root 'demo.work.sqlite3'
$inputFile = Join-Path $root 'demo.dll'
function Invoke-CallScopeWork {
    $raw = & $cli work @args --queue $queue --json
    if ($LASTEXITCODE -ne 0) { throw "Queue request failed. $raw" }
    $raw | ConvertFrom-Json
}
```

**Coordinator.** Create the workspace first. Seed the queue once before workers start. The first `add` creates the database. Repeating an identical task key and brief preserves its current state. A different brief for an existing key is rejected.

```powershell
New-Item -ItemType Directory -Force -Path $root | Out-Null
Invoke-CallScopeWork add --agent lead --task demo.entry_alpha --note 'Review direct calls from entry_alpha'
Invoke-CallScopeWork list
```

**Worker.** Save the assignment returned by `claim`. Omit `--task` to claim the oldest available item. Save evidence under an assignment-specific filename. Use a new queue key for another build. Submit a short identifier or a relative reference such as `ev/v1.md`. The queue rejects rooted paths, drive or URI prefixes, home shortcuts such as `~name/`, parent traversal and surrounding whitespace. Free text and earlier event history remain unchanged.

```powershell
$job = (Invoke-CallScopeWork claim --agent analyst --task demo.entry_alpha --lease-seconds 3600).task
$ref = "calls-$($job.token).json"
& $cli callees $inputFile entry_alpha --depth 1 --json --out (Join-Path $root $ref)
if ($LASTEXITCODE -ne 0) { throw 'Analysis failed. Keep or release the claim.' }
Invoke-CallScopeWork submit --agent analyst --task $job.task --token $job.token --evidence $ref --note 'Check direct calls against the input'
```

**Reviewer.** Read the submitted evidence, verify the file belongs to this assignment and repeat the check independently. CallScope stores the reference as text. It never opens the referenced file. Use `accept` only after the check passes. Otherwise use `return` with a reason. The submitter cannot review the same submission.

```powershell
$item = (Invoke-CallScopeWork list --task demo.entry_alpha).tasks[0]
if ($item.status -ne 'submitted') { throw 'No current submission' }
$item
Invoke-CallScopeWork history --task $item.task
# After independent verification, choose one action.
# Invoke-CallScopeWork accept --agent reviewer --task $item.task --token $item.token --note 'Direct calls checked'
# Invoke-CallScopeWork return --agent reviewer --task $item.task --token $item.token --note 'Please account for indirect calls'
```

Keep queue notes short and neutral, for example `Static replay checked`. The clean-room check can reject a tool name or technical term even in a sentence without addresses. If a request is refused, check the named field, keep the details in private evidence and retry with the current token after verifying ownership.

## Discover functions and open the live board

Use the PowerShell helper above. Start with a new queue per input build to make claiming the next task predictable. New queues use format v3. Older v1 queues support manual work and board reads. The experimental v2 format supports discovery and read-only replay. Opening a queue never silently upgrades it.

To carry a v1 or experimental v2 queue forward, stop all writers and make a consistent SQLite backup. Use SQLite's backup API or close every connection before copying a fully checkpointed database. Run `work upgrade --queue COPY --agent lead` on a separate working copy. Keep the original. Inspect the snapshot and history on the new copy. Check task IDs, owners, lease tokens, pending evidence, prior checks and event order. A failed upgrade leaves the previous schema intact. Older clients cannot use v3. Move all participants to the same version and queue path before resuming. A past acceptance without recorded review remains historical and earns no verified bytes.

```powershell
$queue = Join-Path $root 'functions.work.sqlite3'
Invoke-CallScopeWork discover $inputFile --agent lead --checkable-only --all --dry-run
Invoke-CallScopeWork discover $inputFile --agent lead --checkable-only --all
& $cli work board --queue $queue --port 0 --open
```

On Windows, put the queue beside `callscope.exe` as `team.work.sqlite3` and double-click the EXE in Explorer. For a different queue, drag the queue file onto the EXE by itself. Without an adjacent queue the normal progress viewer remains available. In a terminal, use the command above or omit `--open` to print a loopback address without opening the browser.

Leave the terminal running until you press Ctrl+C or use `--seconds 600` for a bounded session. The board refreshes every two seconds while visible. Open a worker's assignment to inspect its history and latest receipt. The roster shows up to 50 owners with a current lease or pending submission, even if the task table is filtered. Agent IDs and lease records do not verify whether a process is still running. Enter your ID to prepare a PowerShell command. Review and run it in a second terminal. The browser has no write endpoint. Other local processes can read the board. Keep this service on a trusted machine.

## Give two agents one goal

Enter the first worker's ID at the top, choose **Set goal**, select a cumulative target and click **Apply**. Use **Copy agent command** and paste the command into that worker's local session along with its instructions and trusted input locations. Repeat with a different ID for each worker. The goal belongs to the current tab. The CLI checks the target on every request. The board never starts a model, runs a compiler or approves work.

```powershell
$step = Invoke-CallScopeWork next --agent analyst-a --goal exact_bytes --target 101
$step | ConvertTo-Json -Depth 6
```

Run the same command again after each handoff. Each request checks the queue total and selects at most one eligible task in one transaction. `accepted` counts all accepted tasks. `exact` counts independently accepted exact functions and `exact_bytes` counts their checked spans. Both exact goals select contiguous `.pdata` functions. The target is a positive integer. Assignments already in flight can take the final total past the goal.

| Response | Worker action |
| --- | --- |
| `claimed` or `resume` | Use the returned `task.task` and `task.token`. Inspect `function` when present. Renew before expiry. Verify, submit or release this assignment before requesting another. Resuming a lease does not renew it. |
| `waiting` | Inspect pending peer reviews and current leases. Review a different worker's evidence if eligible. Back off or report a blocked queue instead of polling continuously. |
| `exhausted` | Stop and report that no eligible work remains for this ID. A worker's own released or returned tasks require deliberate reassignment. |
| `reached` | Stop taking assignments. Resolve any outstanding lease separately. |

An agent session must run the commands and inspect the output. For unattended work give it a time limit and a review policy. Closing the browser leaves leases and running agent sessions alone. Every reviewer must check the supplied inputs before running any compiler.

Discovery reads executable x64 runtime function ranges from `.pdata`. It can also infer boundaries for exported functions through the call graph. The optional `--checkable-only` mode skips the export scan and selects single, contiguous runtime functions. It cannot guarantee a successful compile. Internal leaves without runtime records or exports can be absent. The board counts primary function spans for this queue, excluding cold chunks. That total is not whole-binary coverage.

- A task key binds the full input SHA-256 and primary RVA. Repeating an identical page preserves claims and reviews. A changed input creates distinct tasks. A conflicting record stops the batch.
- Use `--all` instead of `--limit` to publish all eligible rows from the chosen offset, up to 1,000 per transaction. Discovery still builds the sorted index in memory. Earlier batches survive a failed write. Correct the problem and rerun with the same image and filters from the reported offset. After a hard interruption you can safely repeat the full command. A dry run counts candidates without opening the queue.
- Use `--named-only` for eligible symbolic exports or `--min-size` and `--max-size` for inclusive byte bounds. Results sort by size, then RVA. `--limit` defaults to 100. Pass each returned `next_offset` to `--offset` with the same filters until it is null. Preview shows at most ten rows. An empty selection creates no queue.
- The default scan refuses packed or high-entropy sections. Only use `--force-packed` after checking the input and understanding why the heuristic triggered.
- `Invoke-CallScopeWork snapshot --status ready --search alpha` gives JSON for agents. Use `--task` for one task, `--limit` up to 200 and `--offset` to page. Counts and rankings cover the whole queue. History and receipts contain private build metadata. Keep the database, board and snapshots local.

## C2Scope check and independent replay

Use a trusted local x64 MSVC compiler, a compatible local C2Scope checkout with `tools/x64check.py` and a Python interpreter with the checker's prerequisites. Supply explicit absolute paths in `$compiler`, `$checker` and `$python`. They are external tools. Only compile trusted, self-contained source. The compiler runs in a temporary folder with `/c /Gy` and default options `/O2,/GS-,/MT`. The checker uses the Python object API. No link or execution of the input PE or candidate occurs in this workflow. This is not a sandbox.

```powershell
# Worker in a queue seeded with --checkable-only
$job = (Invoke-CallScopeWork claim --agent analyst).task
$source = Join-Path $root "candidate-$($job.token).cpp"
# Prepare the candidate in your own folder before proceeding.
$inputs = @('--pe',$inputFile,'--source',$source,'--compiler',$compiler,'--checker',$checker,'--python',$python)
Invoke-CallScopeWork verify --agent analyst --task $job.task --token $job.token @inputs
Invoke-CallScopeWork checks --task $job.task
Invoke-CallScopeWork submit --agent analyst --task $job.task --token $job.token --source $source --evidence "candidate-$($job.token).cpp"

# Another agent uses the same queue and locally supplied tools, input and inspected source.
$item = (Invoke-CallScopeWork snapshot --task $job.task).tasks[0]
Invoke-CallScopeWork replay --record --agent reviewer --task $item.task --token $item.token @inputs
# Only after a successful independent review
Invoke-CallScopeWork accept --agent reviewer --task $item.task --token $item.token --source $source
```

Use `--flags '/O2,/GS-,/MD'` to supply alternative allowed options to both checks. For example, add `/arch:AVX` for a target using AVX or `/GA` when testing executable-specific thread-local storage access. These are opt-in compiler settings. Keep the exact same flags in the same order for replay. A flag can change the emitted instructions, and the checker must still resolve every relocation.

Replay checks the submitted or accepted exact receipt against the supplied source, tool and target hashes, flags and relocation count. A plain replay leaves the queue unchanged. Use `--record` on a pending exact submission to attach the review to its latest check. The latest recorded replay must have succeeded under the accepting reviewer's ID. A subsequent recorded mismatch or checker failure blocks acceptance until a successful recorded replay. Invalid inputs can be rejected before a check starts. A completed review cannot be revised with `--record`.

Inspect `work checks --task KEY` for up to 100 checks and 100 recorded replays with their reviewer and originating check ID. A queue is cooperative. It cannot establish who controls an ID. Use a separate trusted reviewer, inspect the code and results, and store your own evidence. General research submissions can be accepted without replay, with no exact byte credit.

The latest recorded check for the current lease determines eligibility. A mismatch or failed compile exits nonzero and cannot earn exact bytes. Inspect `work checks --task KEY` for up to 100 attempts, newest first. An invalid request may fail before recording an attempt. A stale lease cannot attach a late check. Returning a submission preserves old receipts for inspection and resets eligibility on the next lease.

Only accepted exact results count toward the byte leaderboard. Exact means that C2Scope compared the selected span and resolved its COFF relocations. Its rules allow trailing padding and equivalent pooled literals. Diagnostics count checker messages, not differing bytes. This check does not establish matching unwind data, exception handlers, behavior, source provenance or whole-program equivalence. Receipts identify the main checker, adapter, compiler, adjacent backend when present, source, PE, span and generated object. They do not fingerprint the full environment, headers or all imported Python modules.

From a source checkout, run `scripts/test_work_c2.ps1 -Cli $cli -Compiler $compiler -Checker $checker -Python $python` to build a synthetic test DLL using the sibling linker and check one match plus two negative controls. The fixture DLL is never executed.

## Recovery and evidence

- `renew --agent analyst --task KEY --token N --lease-seconds 3600` resets a live lease from now. Durations range from 1 to 86400 seconds, default 3600. `expires_at` uses Unix seconds. `release --agent analyst --task KEY --token N --note 'Reason'` returns work to the queue. Both require an active lease.
- After interruption, use `list --task KEY` and `history --task KEY`. Confirm the status, agent and original token before resuming. A new claim gets a new token even for the same agent. An expired lease can be claimed by anyone. A pending submission stays available for review without renewal. Returned work retains earlier evidence as context and requires a fresh claim.
- A nonzero exit can mean no available work, stale ownership, an invalid request or a storage failure. Check the response and history before retrying. Use a dedicated local file, never a live synced or network copy. Do not use the queue file for `--map`, `--db` or `--out`.
- A **token** identifies one assignment. A **batch ID** groups edits in a separate annotation map for rollback. Choose a distinct batch ID per independently reversible change. A **review acceptance** records a human or agent decision. Only an external comparison against the target binary can establish a byte match. Keep those receipts separately.
- Use `callscope work --help` for all operations. IDs are short ASCII identifiers. Agent names are case-insensitive and task keys are case-sensitive. Use brief symbolic descriptions and private relative references. Keep raw dumps, addresses and executable data out of notes and evidence fields.

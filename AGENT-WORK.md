# Working together on one computer

CallScope 0.2.0 uses version 1 of the SQLite work queue. Start a new queue for each project. Assign work explicitly with `work add`. Acceptance records peer review. It does not award verified bytes or run a compiler.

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

## Recovery and evidence

- `renew --agent analyst --task KEY --token N --lease-seconds 3600` resets a live lease from now. Durations range from 1 to 86400 seconds, default 3600. `expires_at` uses Unix seconds. `release --agent analyst --task KEY --token N --note 'Reason'` returns work to the queue. Both require an active lease.
- After interruption, use `list --task KEY` and `history --task KEY`. Confirm the status, agent and original token before resuming. A new claim gets a new token even for the same agent. An expired lease can be claimed by anyone. A pending submission stays available for review without renewal. Returned work retains earlier evidence as context and requires a fresh claim.
- A nonzero exit can mean no available work, stale ownership, an invalid request or a storage failure. Check the response and history before retrying. Use a dedicated local file, never a live synced or network copy. Do not use the queue file for `--map`, `--db` or `--out`.
- A **token** identifies one assignment. A **batch ID** groups edits in a separate annotation map for rollback. Choose a distinct batch ID per independently reversible change. A **review acceptance** records a human or agent decision. Only an external comparison against the target binary can establish a byte match. Keep those receipts separately.
- Use `callscope work --help` for all operations. IDs are short ASCII identifiers. Agent names are case-insensitive and task keys are case-sensitive. Use brief symbolic descriptions and private relative references. Keep raw dumps, addresses and executable data out of notes and evidence fields.

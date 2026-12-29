# Private automatic C++ verification

[CallScope Hub](HOSTED-QUEUE.md) can check a submission on an operator-controlled Windows machine. Contributors need an invitation, a task brief and a text editor. They can claim, submit and revise in the browser without installing C2Scope, MSVC or a local checker. The current task list gives an opaque ID and size. Provide a clean, authorized function specification separately. Never attach original game code or disassembly.

## Contributor workflow

1. Claim one function. Confirm that checks are enabled. Write one self-contained ASCII C++ translation unit with the requested symbol and signature.
2. Enter an opaque result ID, attach the file and submit. The author and reviewers see the result on the board. Keep your own file. A revision opens a fresh claim with a new token and an empty form.
3. A reviewer inspects an exact result independently and accepts or returns it. An exact result alone grants no public credit. The worker can be offline for days. Waiting submissions stay queued. Members see how many are waiting and when the checker last contacted the board. After five minutes without authenticated contact it appears offline.

| Result | Meaning and next step |
| --- | --- |
| queued / running | The submission is awaiting the worker or has a live verification lease. |
| exact | Two fresh compiles matched the entire configured function code span including supported fixups. Await independent review. |
| mismatch | The compiled function differs in size or bytes. Use **Start revision** when you are below your claim limit. |
| compile_error | MSVC reported failure after the compiler self-test passed. Revise the source. |
| unsupported | A target, size, source feature, symbol, object layout or relocation is outside the configured subset. Revise the submission or request operator review. This includes excess CPU, memory or object size and inconsistent rebuilds. |
| held | Screening flagged the submission or five leases expired. A reviewer can return it with a reason. The operator can release an inspected submission from the checker. Held work cannot be accepted. |
| worker_error | A worker fault occurred. The operator should check the host and a reviewer can return the job. |
| No result | Manual review, a private status hidden from this viewer, or a task that has no submission. |

**Limits.** At most 256 KiB of source. Use plain ASCII without BOM, includes, preprocessor directives, assembly, modules, backslashes or compiler pragmas. Time, date and timestamp macros are refused. The verifier hands a job back if only the wall-clock backstop fires. Unexpected compiler exits trigger an independent self-test before the checker continues. Conservative checks may also reject those tokens in comments or identifiers. Use an AMD64 MSVC `/Gy` function with its own COMDAT code section and a unique external symbol. When several functions share an object, the verifier selects only the configured symbol. Sibling code is never substituted or credited. Local MSVC metadata labels can coexist with the selected function. The worker uses compile-only mode with `/X` and an operator allowlist of code generation flags. The Rust comparator resolves AMD64 REL32 references, including REL32_1 to REL32_5 before an immediate, using the private binding map. It declines unknown and overlapping relocations, TLS fixups, ambiguous symbols and unsupported objects. There is no private checker fallback. The comparison covers code bytes only. It makes no guarantee about behavior, data sections, unwind records, a linked program or authorship.

## Operator setup

The Hub can run separately on Linux or Windows. A dedicated Windows VM is safer. For invited contributors the operator may instead run a checker intermittently on a personal Windows PC. A compiler or isolation flaw could expose local files, credentials, private reference material or network resources with the operator’s permissions. Use a non-admin identity, local trusted compiler, constrained storage, patched host and restricted network access to the chosen Hub. Run a synthetic rehearsal before enabling any outside invitations. Keep all reference material and configuration under private ACLs off the web host, outside source control, outside synced folders and inaccessible to app packages. Use a separate Hub database per project and pinned configuration.

Build with the repository Rust toolchain in a Windows MSVC build shell. No native decompiler, Python, C2Scope or game installation is required by the verifier.

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --locked --release --target x86_64-pc-windows-msvc -p callscope-hub -p callscope-verifier
```

Use [the Hub setup](HOSTED-QUEUE.md) to make a **new** board named `demo`. For a local rehearsal use port 7851. Import `plus-one,4` through the admin dashboard. In a private directory on the worker, create an example reference and manifest. Replace the compiler directory with the local folder containing the x64-targeting cl.exe, c1xx.dll, c2.dll and English 1033/clui.dll. Do not distribute compiler files. Use the actual HTTPS origin in production, without a trailing slash or /work path.

```powershell
[IO.File]::WriteAllBytes((Join-Path $PWD 'sample.bin'),[byte[]](141,65,1,195))
```

Save as UTF-8 without BOM in `demo.verifier.private.json`.

```json
{
  "origin": "http://127.0.0.1:7851",
  "project": "demo",
  "compiler_dir": "C:/local-msvc/bin/Hostx64/x64",
  "reference_file": "sample.bin",
  "functions": [
    {
      "id": "plus-one", "symbol": "plus_one",
      "offset": 0, "bytes": 4, "address": 4096,
      "flags": ["/O2", "/GS-", "/MD", "/W0"], "bindings": {}
    }
  ]
}
```

The reference file can be a private flat pack of approved target spans. Relative file names resolve against the config folder. Offsets are raw file offsets. Addresses and binding values are unsigned decimal virtual addresses, both from the same layout. Bindings map external COFF symbol names to their resolved addresses. Use a reviewed complete manifest of up to 5,000 functions and 256 MiB of selected reference data. No member-supplied compiler switches, paths, objects, symbols or addresses are accepted through the job API.

```powershell
$pin = & .\callscope-verifier.exe pin .\demo.verifier.private.json
if ($LASTEXITCODE) { throw 'Cannot pin verifier inputs' }
& .\callscope-verifier.exe check .\demo.verifier.private.json $pin
if ($LASTEXITCODE) { throw 'Isolated compiler preflight failed' }
```

Review the inputs before approving the pin. It binds the raw config, referenced spans and staged compiler files. The OS, system DLLs and verifier executable require separate operator provenance. Pinning is a consistency check, not remote attestation. Changing the config including whitespace, compiler or target data requires a new board, except when you only [add functions](#add-functions-to-a-running-board). Keep a copy of the approved pin separately from the config.

On the Hub host, supply the approved pin to the operator CLI. Protect stdout. Enabling prints a new verifier key once. Transfer it privately to the verifier service identity only.

```sh
callscope-hub enable-verification --db project.sqlite3 --pin "$APPROVED_PIN"
```

### Add functions to a running board

Keep the old config file. Write a second one with every old function unchanged and the new ones added, then compare them on the checker PC:

```powershell
& .\callscope-verifier.exe extends .\old.private.json .\new.private.json
```

This loads both configs. It fails unless the board, project and compiler files are the same and every old function has the same symbol, flags, bindings, position and target bytes. On success it prints both pins. Stop the checker and the Hub, back up the database, then replace the pin on the Hub host before importing the new functions:

```sh
callscope-hub extend-verification --db project.sqlite3 --from "$OLD_PIN" --pin "$NEW_PIN"
```

The Hub never sees the configs, so it relies on you having run `extends`. Claims, submissions, history, accepted work and the worker key stay. Exact results that nobody has accepted yet, and checks in progress, are queued again under the new pin. A checker with the old pin is refused. The board records each earlier pin and never takes one back. Then start the checker with the new config. Copy its settings file under the new name. Local approvals of held work belong to the old pin, so review and release that work again.

### Local settings and screening

Use a separate private file next to the manifest. Append `.settings.json` to its full name, for example `demo.verifier.private.json.settings.json`. The following values illustrate a local screening program. Replace its path with the trusted program on the checker PC. Keep the program list, limits, approval files and screening settings outside the pinned manifest.

```json
{
  "pause_programs": ["ExampleGame.exe"],
  "screen_command": ["C:/local-tools/screen.exe", "--read-only"],
  "screen_timeout_ms": 120000,
  "cpu_ms": 15000,
  "wall_ms": 90000,
  "memory_mib": 512,
  "scratch_mib": 64
}
```

**Compiler scratch storage.** The example above uses a job write watchdog. A single fast write can finish before Windows notifies the checker. Use a dedicated, capacity-limited filesystem before accepting untrusted work.

For a hard ceiling on the compiler working directory, add `"scratch_volume": "X:"` alongside `"scratch_mib": 64` in the local settings, substituting the drive letter of an **already provisioned**, fixed-size local NTFS volume. Its label must be `CS_SCRATCH` and its root must contain a real `CallScopeScratch` directory reserved for the checker account. Keep the volume private, fixed in size and under trusted administration. The checker never provisions disks. The limit applies to the entire filesystem's allocation capacity, including other files and filesystem overhead. Usable space is smaller. A free-space reading or user quota on a larger disk does not qualify.

Run `check` again after configuring the sidecar. When present, the sidecar must validate. The checker pins the volume identity for the run and rechecks it before polling and compiling. Missing, invalid, changed, oversized or redirected scratch locations stop work. An explicit null is invalid. Omitting the option keeps watchdog-only behavior. The compiler working directory, source, object and MSVC intermediate files share one bounded job directory. Windows may reset both temp variables to the new AppContainer's `AC\Temp` folder. Denying writes there can cause C1083 on toolchains that create `_CL_` files. The checker makes the fresh AC tree read-only to the package, then redirects its empty Temp directory to the job directory with an NTFS junction. It verifies both directory identities before launching the compiler. Setup errors stop the job without falling back to a larger disk. Run the preflight with the compiler you intend to use.

The verifier holds the junction open through the compiler's lifetime. On completion, timeout or cancellation it stops the child before detaching the junction. After a hard kill the next bounded `check` or polling worker startup uses the abandoned job's owner marker to remove the junction metadata without traversing its target, then reclaims bounded scratch separately. Leave active markers alone. This limit covers the compiler workspace and redirected temporary files. Tool staging, other profile locations, resources accessible to app packages, the screening command and the Hub still require their own storage limits.

The command must begin with an absolute local executable. The checker adds the path of the source file as its last argument. It starts without a shell in a fresh directory containing only the source, with a minimal environment and no checker key. It discards stderr, limits stdout to 4,096 bytes and terminates the job tree on timeout. A successful command must exit zero and print exactly one line, `pass SHA256` or `hold SHA256`, using the lowercase digest of the submitted bytes. A final LF or CRLF is allowed. A pass permits only a sandboxed compile. Other responses return the job for a later run. Three consecutive screening errors stop the checker. No screening text goes to the Hub.

**The screening program runs outside the compiler sandbox.** Treat instructions in source and comments as untrusted. Disable the model's file, shell and network tools. The trusted wrapper should only read the provided source and send it to the disclosed AI service. Use an isolated account and a tool with no ambient access to personal data. The checker's process restrictions alone cannot enforce those service settings. Without a command, polling refuses to start unless the operator explicitly writes `{"screening_off":true}` in the settings file. Use this only for controlled tests. The Hub has no screening override.

Inject `CALLSCOPE_VERIFIER_KEY` privately into the worker environment. Never give it to contributors or use it in URLs, command arguments or shell history.

```powershell
& .\callscope-verifier.exe drain .\demo.verifier.private.json $pin
```

`check` performs a known-answer compile without polling. The polling commands repeat it after checking the pause list. `once` handles one job or reports idle. `run` polls with a bounded idle delay and short retries for interrupted connections. It stops on worker faults, credential failures, invalid responses or sustained failures. Watch service exit codes and investigate repeated errors. All operator commands run in the foreground. No installer or startup task is needed.

`drain` checks waiting work, waits for prior in-flight leases to finish or expire and prints a count for each observed result. A screen failure or wall timeout defers that submission until a later run. `run` retries deferred work after a cooldown. Keep a single checker on the PC. It locks the configuration and works serially at low priority. The pause list takes executable basenames. A match blocks new work and is checked again after screening and before each compile. Use Ctrl+C to finish or hand back the current item. A force-kill leaves the lease to expire.

After independently reviewing a held submission, run `callscope-verifier release CONFIG PIN TOKEN SHA256` on the checker. The command records a private local approval under `CONFIG.approvals` bound to the manifest pin, token and source hash. It asks the Hub to reset the held job to zero attempts and queue it. The checker validates source bytes against the digest on every pickup. A different token or digest requires fresh screening. Keep the manifest directory writable only by the operator. The compiler, reference pack, manifest and approvals remain on the PC.

Try submitting `extern "C" int plus_one(int a) { return a + 2; }`, then revise the constant to one. Only the second version should be eligible for acceptance.

## Boundaries and recovery

- Hub schemas 1 to 3 upgrade on first open. Older programs cannot open an upgraded board. Stop all old writers and back up the database consistently first. Existing submissions stay manual. Only new source submissions made while enabled queue automatically. While verification is enabled, every new submission requires source. Disabling pauses existing checks and revokes the key. Submissions made during a pause are manual. Stop intake during maintenance if you require verification on every task.
- The private worker sends outbound requests to `/work/api/verify-next` with the approved pin. It reports a result with a task ID, token, lease nonce, pin and digest. Additional checker-only actions report availability, defer tokens, renew or refund a lease and release held work. Requests require the verifier bearer key, which cannot act as an agent or reviewer. HTTPS is required away from literal IPv4 loopback. The client disables redirects, cookies, ambient authentication and proxies. The Hub never receives the target file, toolchain, private extensions, compiler transcript, object or byte diff.
- The Hub retains private source in plaintext SQLite, including previous revisions. Restrict storage, backups and proxy buffering. Protect all credentials and disable body logging. The verifier has no listening port. It can read submitted source and issue verdicts, so compromise of its key requires rotation and a review of prior results.
- Each compile uses a fresh Windows AppContainer with no added capabilities, a single-process job, a 512 MiB job memory limit, a 15-second CPU budget, a 90-second wall-clock backstop and a 4 MiB object limit. Only selected tool files, a fresh working directory and the submission are staged. A system AppContainer can still access resources granted to app packages. This is defense in depth. Keep explicit ACLs and storage limits. The watchdog and the optional bounded workspace cover different limits. Reserve free space separately. The worker never links or runs candidate code. Scratch files and temporary profiles are removed after each compile. Startup reclaims abandoned workspaces with checker-owned markers. Inspect unmarked older leftovers separately.
- The verifier lease lasts 180 seconds. The worker renews every 45 seconds. The next poll reclaims stale jobs. A fifth consecutive expiry holds the job for review. An explicit hand-back refunds its attempt. Old leases cannot finish a returned or replaced submission. Reissue `enable-verification` with the same pin to rotate and fence old leases. Run `callscope-hub disable-verification --db project.sqlite3` to revoke access. Re-enabling resumes pending jobs. A reviewer may return a blocked attempt. An author revision is recorded as an author return and fresh claim in one transaction.
- Before exposure, test the actual HTTPS proxy, origin, credential rotation, backup/restore and worker account on the intended machines. Apply request and storage quotas. No automatic retention policy is provided.

## Repeatable local tests

```powershell
cargo test --locked -p callscope-hub -p callscope-verifier
cargo clippy --locked -p callscope-hub -p callscope-verifier --all-targets -- -D warnings
$env:CALLSCOPE_HUB_BIN = (Resolve-Path 'target/x86_64-pc-windows-msvc/release/callscope-hub.exe').Path
$env:CALLSCOPE_VERIFIER_BIN = (Resolve-Path 'target/x86_64-pc-windows-msvc/release/callscope-verifier.exe').Path
$env:CALLSCOPE_MSVC_BIN = 'C:/local-msvc/bin/Hostx64/x64'
node --test scripts/test_hosted_queue.cjs scripts/test_verification_ui.cjs scripts/test_verifier.cjs
```

These tests use synthetic code, disposable identities and local HTTP. No real queue, target executable or external account is needed.

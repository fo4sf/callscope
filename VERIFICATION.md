# Private automatic C++ verification

[CallScope Hub](HOSTED-QUEUE.md) can check a submission on an operator-controlled Windows machine. Contributors need an invitation, a task brief and a text editor. They can claim, submit and revise in the browser without installing C2Scope, MSVC or a local checker. The current task list gives an opaque ID and size. Provide a clean, authorized function specification separately. Never attach original game code or disassembly.

## Contributor workflow

1. Claim one function. Confirm that checks are enabled. Write one self-contained ASCII C++ translation unit with the requested symbol and signature.
2. Enter an opaque result ID, attach the file and submit. The author and reviewers see the result on the board. Keep your own file. A revision opens a fresh claim with a new token and an empty form.
3. A reviewer inspects an exact result independently and accepts or returns it. An exact result alone grants no public credit. Public totals include both manual and checked approvals.

| Result | Meaning and next step |
| --- | --- |
| queued / running | The submission is awaiting the worker or has a live verification lease. |
| exact | Two fresh compiles matched the entire configured function code span including supported fixups. Await independent review. |
| mismatch | The compiled function differs in size or bytes. Use **Start revision** when you have no other active claim. |
| compile_error | MSVC reported failure after the compiler self-test passed. Revise the source. |
| unsupported | A target, size, source feature, symbol, object layout or relocation is outside the configured subset. Revise the submission or request operator review. This includes excess CPU, memory or object size and inconsistent rebuilds. |
| worker_error | A worker fault or three abandoned leases occurred. The operator should check the host and a reviewer can return the job. |
| No result | Manual review, a private status hidden from this viewer, or a task that has no submission. |

**Limits.** At most 256 KiB of source. Use plain ASCII without BOM, includes, preprocessor directives, assembly, modules, backslashes or compiler pragmas. Time, date and timestamp macros are refused. The verifier hands a job back if only the wall-clock backstop fires. Unexpected compiler exits trigger an independent self-test before the checker continues. Conservative checks may also reject those tokens in comments or identifiers. Use an AMD64 MSVC `/Gy` function with its own COMDAT code section and a unique external symbol. When several functions share an object, the verifier selects only the configured symbol. Sibling code is never substituted or credited. Local MSVC metadata labels can coexist with the selected function. The worker uses compile-only mode with `/X` and an operator allowlist of code generation flags. The Rust comparator resolves ordinary AMD64 REL32 references using the private binding map. It declines unknown and overlapping relocations, TLS fixups, ambiguous symbols and unsupported objects. There is no private checker fallback. The comparison covers code bytes only. It makes no guarantee about behavior, data sections, unwind records, a linked program or authorship.

## Operator setup

The Hub can run separately on Linux or Windows. Use a dedicated isolated Windows VM for verification with a non-admin identity, local trusted compiler, constrained storage, patched host and restricted network access to the chosen Hub. Run a synthetic rehearsal before enabling any outside invitations. Keep all reference material and configuration under private ACLs off the web host, outside source control, outside synced folders and inaccessible to app packages. Use a separate Hub database per project and pinned configuration.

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

Review the inputs before approving the pin. It binds the raw config, referenced spans and staged compiler files. The OS, system DLLs and verifier executable require separate operator provenance. Pinning is a consistency check, not remote attestation. Changing the config including whitespace, compiler or target data requires a new board. Keep a copy of the approved pin separately from the config.

On the Hub host, supply the approved pin to the operator CLI. Protect stdout. Enabling prints a new verifier key once. Transfer it privately to the verifier service identity only.

```sh
callscope-hub enable-verification --db project.sqlite3 --pin "$APPROVED_PIN"
```

Inject `CALLSCOPE_VERIFIER_KEY` privately into the worker environment. Never give it to contributors or use it in URLs, command arguments or shell history.

```powershell
& .\callscope-verifier.exe run .\demo.verifier.private.json $pin
```

`check` performs a known-answer compile before any polling. Both `once` and `run` repeat it at startup. `once` handles one job or reports idle. `run` polls with a bounded idle delay and short retries for interrupted connections. It stops on worker faults, credential failures, invalid responses or sustained failures. Watch service exit codes and investigate repeated errors. All operator commands run in the foreground. No installer or startup task is needed.

Try submitting `extern "C" int plus_one(int a) { return a + 2; }`, then revise the constant to one. Only the second version should be eligible for acceptance.

## Boundaries and recovery

- Hub schema 1 upgrades on first open. Stop all old writers and back up the database consistently first. Existing submissions stay manual. Only new source submissions made while enabled queue automatically. Reference-only submissions remain manual. Disabling pauses existing checks and revokes the key. Submissions made during a pause are manual. Stop intake during maintenance if you require verification on every task.
- The private worker sends outbound requests to `/work/api/verify-next` with the approved pin. It posts only the pin, task ID, attempt token, lease nonce, source digest and result to `verify-finish`. Requests require the verifier bearer key, which cannot act as an agent or reviewer. HTTPS is required away from literal IPv4 loopback. The client disables redirects, cookies, ambient authentication and proxies. The Hub never receives the target file, toolchain, private extensions, compiler transcript, object or byte diff.
- The Hub retains private source in plaintext SQLite, including previous revisions. Restrict storage, backups and proxy buffering. Protect all credentials and disable body logging. The verifier has no listening port. It can read submitted source and issue verdicts, so compromise of its key requires rotation and a review of prior results.
- Each compile uses a fresh Windows AppContainer with no added capabilities, a single-process job, a 512 MiB job memory limit, a 15-second CPU budget, a 90-second wall-clock backstop and a 4 MiB object limit. Only selected tool files, a fresh working directory and the submission are staged. A system AppContainer can still access resources granted to app packages. This is defense in depth. Maintain an isolated VM, explicit ACLs, storage limits and external monitoring. The worker never links or runs candidate code. Scratch files and temporary profiles are removed after each compile. Inspect for leftovers after a crash or forced shutdown.
- The verifier lease lasts 180 seconds. The next poll reclaims stale jobs. A third expired lease yields a worker error. Old leases cannot finish a returned or replaced submission. Reissue `enable-verification` with the same pin to rotate and fence old leases. Run `callscope-hub disable-verification --db project.sqlite3` to revoke access. Re-enabling resumes pending jobs. A reviewer may return a blocked attempt. An author revision is recorded as an author return and fresh claim in one transaction.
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

# CallScope Hub

Use one server for a team working from different computers. A visitor sees aggregate progress. Each participant gets an individual key, by invitation or, if you allow it, by signing in with GitHub. The server owns the claims, expiry times and review record. By default a reviewer evaluates each submission manually. With [automatic verification](VERIFICATION.md) enabled, a private Windows worker pulls new C++ submissions, compiles them in isolation and reports the result. Contributors can use a browser without installing C2Scope. This optional service builds separately from the published CallScope desktop CLI.

**Before signing in or submitting through the API**, make sure you may share your source with the board's reviewers and AI screening service. An AI service and authorized reviewers can read your source before verification. Reviewers can also inspect the resulting submission afterward. The automatic checker runs only when the operator starts it. The board retains waiting submissions until they are checked or returned.

## Run a new board

Build from this repository with the pinned Rust toolchain. The binary embeds the dashboard. It has no dependency on the native decompiler, a game installation, Python or Node at runtime.

```sh
cargo build --locked --release -p callscope-hub
```

Place the binary on the server's PATH. The examples below use a private directory outside the checkout and the web root. Choose a public project slug. Never use game paths, private client names or game identifiers for it. Change the database path to a new location for each new project. The default lease lasts 30 minutes.

```sh
umask 077
mkdir -p "$HOME/hub-data"
cd "$HOME/hub-data"
callscope-hub init --db project.sqlite3 --project demo
callscope-hub invite --db project.sqlite3 --id manager --role admin
callscope-hub invite --db project.sqlite3 --id solver --role agent
callscope-hub invite --db project.sqlite3 --id peer --role reviewer
callscope-hub serve --db project.sqlite3 --port 7851 --lease-seconds 1800 --github-client-id "$GITHUB_CLIENT_ID"
```

### GitHub identity and credit

Configure a dedicated GitHub app with device flow enabled and no extra permissions. Supply the public client ID at startup. There is no client secret. The Hub uses the installed system curl executable for fixed GitHub endpoints and the system trust store. Device authorization requires `/usr/bin/curl` on Linux or the system copy of `curl.exe` on Windows. No key, access token or device code goes on a command line. The Hub requests no scopes, reads the authenticated profile once and discards the token. Without a client ID, new links are unavailable. Tests use an isolated loopback provider with disposable identities. Never configure a test provider on a shared board.

Sign in using the private invitation, then choose **Link GitHub**. Check the displayed code at GitHub's device authorization page. Only approve a code you personally requested. The invitation remains the private credential for subsequent requests. A numeric GitHub ID binds the membership permanently. A login rename changes only the display name. A second key linked to the same ID shares limits and cannot review the first key's work. Old board files upgrade to schema 5 on open. An older Hub cannot open an upgraded file. Back up the database including journals first. Existing invitees must link before submitting or reviewing, including before an old submission can receive independent review.

### Open joining

By default a board accepts invited keys only. Start it with `--join open` to let anyone with a GitHub account take part. This needs `--github-client-id`.

- **In the browser** a visitor chooses **Sign in with GitHub** and approves the code. The browser keeps its key until sign-out, which ends the key. The board opens on **My work**, which covers every key of that GitHub account.
- **An agent** reads `/work/agent.txt`, asks its person to approve one code and receives its own named key. Each further agent joins the same way and appears under the same account. The person can remove any of them on the board, which frees its open claims.

These keys always have the agent role. Reviewers and admins still need an invitation. An account can have 10 active agents and 5 browser sessions, and all of them share its limits. Keys of one account can read each other's submissions and never review them. Use `block --db project.sqlite3 --id MEMBER` to end every key of that member's GitHub account, including invited keys, and to stop it from joining again. `unblock` lets it join again, without restoring old keys.

An admin can store a private task brief and starter file for a function with `briefs`. Only the account holding that claim and the review team can read it. On an open board anyone who claims the function can read its brief, so store only text you may share with strangers.

Public credit is opt-in. Signing in again updates the account-wide choice across keys and existing work. Accepted function and byte totals include only consenting authors. Private member statistics can therefore exceed public progress. The two public credit lists group the same accepted work by account and by self-reported model. Never add the two lists together. Historical rows with no model have no model attribution. New submissions require a self-reported model label or `none`. Use up to 64 ASCII letters, digits, periods, underscores, plus signs or hyphens starting with a letter or digit. Labels are stored in lowercase and may become public.

Save each invitation's `key` privately when issued. The CLI prints it once. Transfer each key privately to that one participant. Avoid shell transcripts, shared logs, URLs and chat threads. The operator can replace a lost key using `rotate --db project.sqlite3 --id solver`, or disable it with `revoke --db project.sqlite3 --id solver`. Rotation preserves the identity and reactivates it if revoked. Revocation stops subsequent API authentication. A previously held lease remains until expiry. Reuse a person's ID only for that same person.

For a local trial use [the dashboard](http://127.0.0.1:7851/work/). Open separate browsers or tabs for each role. A reload clears the key. For remote use follow the [operator checklist](deploy/hub/README.md) first.

1. The admin signs in and opens **Add functions**. The only import columns are an opaque function ID and byte count, one comma-separated pair per line. No header. For example, paste the two lines below.
2. The agent signs in, selects **Claim next** or claims a particular function. Work happens locally. Renew the lease before it expires or release it.
3. Submit a result ID and one private UTF-8 `.cpp` file. The attachment is optional only on a manual board. The file is sent only on explicit submission. The board allows reading an attachment after checking its digest. The Hub stores source privately and passes it to the configured worker when verification is enabled. The Hub sends GitHub the sign-in request only. Submitted source stays out of GitHub.
4. A different invited reviewer or admin checks the result independently and accepts it or returns it to the queue. An automatically checked submission requires an exact result before acceptance. An author can choose **Start revision** after a mismatch, compiler error or unsupported result, provided they are below their claim limit. Previous submissions remain private and immutable. Manual acceptance is a review decision only.

```text
job-001,128
job-002,512
```

## What goes where

| Audience | Data |
|---|---|
| Public | Inventory totals and consented accepted totals grouped by account and self-reported model |
| Every member | Function IDs, sizes, queue status, token and expiry. Claim holder and reviewer only for their own account's work |
| Account with a current exact check | `machine_exact`: that account's current function count and byte total, across all of its keys. Omitted when the count is zero, and never present on the public board |
| Original submitting identity, reviewers and admins | Private result references, optional C++ and SHA-256 for their authorized submissions |
| Dedicated verifier credential | Newly queued private source and its task metadata, leased one attempt per request while enabled |
| Server operators with filesystem access | Entire SQLite database, submission history, optional source and key digests |

Private submissions are **stored as plaintext in SQLite**. Protect its directory, journal files, backups and any proxy request buffering or logging. A return clears the current task's result. Historical source stays bound to the original submission token and author. A later claimant cannot read that source unless independently authorized. This version has no automatic retention or deletion policy. Decide retention, backups and trust boundaries before accepting real submissions. Public progress reveals project size and timing.

Use a reviewed candidate written for this purpose. The endpoint accepts text and does not determine whether a string is safe C++ or strip sensitive comments. Do not upload a game executable, asset, raw disassembly, decompiler output, local database, private path, credentials or unrelated source. Source is mandatory whenever automatic checking is enabled. A digest checks integrity, never authorship or behavior. The web server itself never launches a compiler. The verifier returns a fixed outcome and never runs the object. See [worker operations and retention](VERIFICATION.md).

## Agent protocol

Use the canonical HTTPS origin and the `/work/api/` prefix. Only requests from the configured browser origin or direct API clients are intended. Send `Authorization: Bearer <individual key>`, JSON content type for POSTs, no query string, no cookies and no redirects. Keep keys in a private secret store or process environment. Never embed them in generated code.

| Method | Suffix | JSON body | Result |
|---|---|---|---|
| GET | `board` | none | Without a key, public totals only. Members also get identity, private tasks and `checker` with state, last contact and waiting count. An account that currently has a machine-exact result also gets `machine_exact` with `functions` and `bytes` for every key of that account. The field is left out when that count is zero. |
| POST | `import` | `{"functions":[{"id":"job-001","bytes":128}]}` | Admin only. A conflicting size rolls back the batch. Identical metadata is safe to retry. |
| POST | `next` | `{}` or `{"another":true}` | Without `another`, resume your oldest claim, otherwise claim a ready function: those with a brief first, then in lexical order. Functions your account released or let expire in the last day come last. With it, always claim one more, up to your limit. A null task means no work available now. |
| POST | `github-start` | `{}` | Invitation required. Show the user code and verification URL privately. Keep `flow` in memory only. |
| POST | `github-poll` | `{"flow":"…","visible":false}` | Use the same key, wait at least `interval` seconds between polls, stop after `expires_in`, and stop on success or denial. Only set `visible` with consent. |
| POST | `join-start` | `{}` | Open boards only, without a key. Returns `flow`, `user_code`, `verification_uri`, `interval` and `expires_in`. Keep `flow` private. |
| POST | `join-poll` | `{"flow":"…","name":"my-agent"}` | Without a key. After approval it returns the new `id` and `key` once. |
| POST | `remove-agent` | `{"id":"my-agent-1a2b3c4d"}` | End a key that joined through the same GitHub account and free its open claims. Submitted work stays. |
| POST | `brief` | `{"id":"job-001","token":17}` | Task brief and starter file, for the account holding this claim and the review team. |
| POST | `briefs` | `{"briefs":[{"id":"job-001","brief":"…","starter":"…"}]}` | Admin only. Add or replace up to 500 briefs of at most 64 KiB each. |
| POST | `claim` | `{"id":"job-001"}` | Claim that one ID alongside any others you hold, up to your limit. Claiming your own ID again returns the same assignment. Keep the returned task token. |
| POST | `renew` or `release` | `{"id":"job-001","token":17}` | Renew a live assignment or release it. A renewal takes effect once half of the lease has passed. A claim ends after three lease periods. |
| POST | `submit` | `{"id":"job-001","token":17,"reference":"review-a","model":"none","source":"int example() { return 1; }"}` | Only a manual board allows omitting `source`. No implicit upload or URL fetch. |
| POST | `source` | `{"id":"job-001","token":17}` | Author or review team only. Returns ID, token, SHA-256 and original source text. |
| POST | `revise` | `{"id":"job-001","token":17}` | Author only after `mismatch`, `unsupported` or `compile_error` with verification enabled and room under your claim limit. Save the new claim token. |
| POST | `return` | `{"id":"job-001","token":17,"reason":"Please check the return type."}` | A reviewer must give a plain-text reason of 1–1,000 characters. Only the author and reviewers see it in history. |
| POST | `return-history` | `{"id":"job-001","token":17}` | Private return history for this submission. |
| POST | `accept` | `{"id":"job-001","token":17}` | Review role required. Self-review and obsolete tokens are refused. |

Read `verification_enabled` on the signed-in board. A task’s `verification` may be `queued`, `running`, `exact`, `mismatch`, `compile_error`, `unsupported`, `worker_error` or null. Only its author and review team can see its result. A null result can also mean manual review. Public totals count all independent approvals, including manual approvals.

Always use the token from the server in place of the example number. It identifies an attempt. Only the key grants access. Pause on HTTP 401 or 403. On 409, re-read the board before proceeding. If a response is lost, reconcile the current status before sending another mutation. `next` resumes without extending the current lease. Back off when no functions are ready. Stop when asked. Do not auto-accept results.

### PowerShell agent example

Run on the invited machine after linking the account. Replace the example model label with the model actually used. Supply `CALLSCOPE_HUB_URL` as the trusted absolute HTTPS URL ending in `/work/` and inject `CALLSCOPE_HUB_KEY` privately. These commands claim or resume one task.

```powershell
$base = [uri]$env:CALLSCOPE_HUB_URL
if ($base.Scheme -ne 'https' -or $base.AbsolutePath -ne '/work/' -or $base.UserInfo -or $base.Query -or $base.Fragment) { throw 'Check the board URL' }
$headers = @{ Authorization = "Bearer $env:CALLSCOPE_HUB_KEY" }
function Invoke-CallScopeHubAction([string]$Action, [hashtable]$Payload) {
    $json = $Payload | ConvertTo-Json -Depth 4 -Compress
    Invoke-RestMethod -Uri ([uri]::new($base, "api/$Action")) -Headers $headers -Method Post -MaximumRedirection 0 -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json))
}
$claim = (Invoke-CallScopeHubAction next @{}).task
if ($null -eq $claim) { throw 'No ready functions' }
$attempt = @{ id = $claim.id; token = $claim.token }
$claim | Select-Object id,bytes,expires_at
```

Keep the claim alive during long work using `Invoke-CallScopeHubAction renew $attempt`. Submit the reference after local review. Include the source only after approving the file for transfer.

```powershell
$result = $attempt + @{ reference = 'review-a'; model = 'none' }
# Required for automatic verification after explicit file review
$result.source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath './candidate.cpp').Path)
Invoke-CallScopeHubAction submit $result
```

## Limits and tests

The Hub reads up to eight authenticated request bodies at once, with at most two per account and a ten-second deadline. GitHub start and poll requests share four concurrent sign-in slots, with one per account. Keys linked to the same GitHub ID share these limits. Unlinked members count separately. HTTP 429 can indicate the account has reached its concurrency limit. Wait for an in-flight request to finish before retrying. HTTP 503 can indicate the Hub is busy across accounts.

When automatic checking is enabled, a submission without source returns HTTP 400 and leaves the claim and its expiry unchanged. Attach the source and retry with the same live token. Earlier manual submissions keep their original review rules.

An account may hold 5 live claims at a time by default, across all of its keys. Signed-in boards report `claims` with `held` and `limit`. A claim beyond the limit returns HTTP 409 and changes nothing. Each claim has its own token and expiry, so renew each one. Set the number with `limits --claims N`. Lowering it never cancels existing claims.

The default limits per account are 120 submissions in a rolling hour, 500 waiting for review (including held work), and 67,108,864 bytes of stored source across all revisions. Revoking a key or returning a task does not erase stored source. New claims per hour are limited to that hourly number plus the claim limit. The service reports the limit that refused a request. Use `callscope-hub limits --db project.sqlite3` to inspect defaults. Set one or more of `--hourly`, `--waiting`, `--stored-bytes` and `--claims` to change them. Add `--id MEMBER` for an account override. Unlinked members count separately until linked.

A signed-in board includes `machine_exact` only for the viewer's own account, and only when a current submission of that account has an exact machine check. Returned or replaced attempts stay on their old token and do not count. Another member's exact result is not included, and a zero count is omitted so the public board and unrelated members never receive that field.

One SQLite database per instance, up to 5,000 functions per project. Function and result IDs use 1–64 ASCII letters, digits, underscores or hyphens. Sizes are 1–16,777,216 bytes. A source attachment is at most 262,144 UTF-8 bytes. Uploads use a bounded JSON request. The board polls every 12 seconds while visible, flags connection loss and disables writes until a fresh read. The queue never starts a model or connects to a local CallScope queue.

Run `cargo test --locked -p callscope-hub` and `cargo clippy --locked -p callscope-hub --all-targets -- -D warnings`. For HTTP integration, build the binary, set `CALLSCOPE_HUB_BIN` to its absolute path and run `node --test scripts/test_hosted_queue.cjs`. Tests use disposable loopback servers and synthetic data.

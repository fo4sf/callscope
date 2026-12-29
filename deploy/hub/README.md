# Operator handoff for the website

**Example for a single Linux host. No live configuration has been applied.** This is a new service. Preserve the existing local viewer, website and private analysis machines. Route only `/work` and `/work/*` to the new listener. All other traffic should keep its current destination. A static hosting service alone cannot run the write API.

[User and agent protocol](../../HOSTED-QUEUE.md) · [Service unit](callscope-hub.service) · [nginx location](nginx-location.conf)

For automatic checking, review [private verifier setup](../../VERIFICATION.md). Keep the worker, its toolchain and its target configuration off the web host. Schema 1 upgrades on first open. Stop older Hub processes and make a consistent private backup first. A worker key grants access to queued source, so use a separate service identity.

## Before routing traffic

1. Confirm which HTTPS origin serves the site. The examples use `https://board.example`. Confirm the reverse proxy can reach a loopback listener on the same host and that port 7851 is free. For a separate public edge, configure an authenticated HTTPS hop to this origin and bypass caching for these two paths. Keep the public host intact. Avoid any proxy, edge transform, analytics script, cookie middleware or debug logger that reads authorization or bodies. If the front door cannot route a path, keep the site unchanged and plan a separate board hostname.
2. Build from the reviewed code on a Linux host with the pinned Rust toolchain and a C compiler for bundled SQLite. Build only the new binary. Check its HTTP suite against a throwaway database first. No game files or native decompiler worker are needed.

```sh
cargo build --release --locked -p callscope-hub
cargo test --locked -p callscope-hub
CALLSCOPE_HUB_BIN="$PWD/target/release/callscope-hub" node --test scripts/test_hosted_queue.cjs
```

3. On an authorized installation, create a dedicated unprivileged system account and group named `callscope-hub`, with no login, and a private directory `/var/lib/callscope-hub` owned by that account, mode 0700. Install the reviewed binary at `/usr/local/bin/callscope-hub`, root owned and executable. Initialize a **new** database once. Never copy, migrate or open an existing local work queue with this service. Choose a neutral public project slug. Run the invitations in a private terminal without recording the returned keys.

```sh
sudo -u callscope-hub /usr/local/bin/callscope-hub init --db /var/lib/callscope-hub/project.sqlite3 --project sample
sudo -u callscope-hub /usr/local/bin/callscope-hub invite --db /var/lib/callscope-hub/project.sqlite3 --id operator --role admin
```

4. Configure the GitHub app for device sign-in with no extra scopes. Set `Environment=GITHUB_CLIENT_ID=...` under `[Service]` in a private service override using the app’s public client ID. Ensure `/usr/bin/curl` and trusted CA certificates are available to this user. Allow outbound HTTPS for GitHub authorization and authenticated profile lookup. Keep request bodies and authorization headers out of logs. Check the origin setting in [the unit](callscope-hub.service). Install the unit in `/etc/systemd/system`, verify it with `systemd-analyze verify`, reload systemd, and start the service after the owner has approved deployment. Check the backend before enabling the path.

```sh
curl -fsS -H 'Host: board.example' http://127.0.0.1:7851/work/api/board
```

5. Back up the existing proxy config. For nginx define `limit_req_zone $binary_remote_addr zone=callscope_traffic:10m rate=10r/s;` and, for an open board, `limit_req_zone $binary_remote_addr zone=callscope_signin:2m rate=30r/m;` and `limit_conn_zone $binary_remote_addr zone=callscope_conn:2m;` once inside `http {}`. Behind a tunnel or reverse proxy, get the visitor address only from a header that the trusted proxy overwrites. Configure the real-IP module to trust only that proxy’s address and reject direct traffic before using the resolved address as a rate-limit key. Do not trust a client-supplied forwarding header. Use [the location snippet](nginx-location.conf) in the canonical HTTPS vhost. Verify with `nginx -t` before reloading. Recheck the location on any upstream proxy. Do not publish the loopback port, expose the state directory as static files or turn on cross-origin access.
   For an open board (`--join open`) keep the snippet's `join-start` location and its `callscope_signin` zone. It sends the resolved visitor address in `X-Client-Address`, overwriting any value from the visitor. The Hub allows five waiting sign-ins per address. Without that header it cannot tell visitors apart.
6. Serve the board only on the selected project origin. Do not add a link, script or background request to the product homepage.

## Test and recover

- Confirm the public API contains only inventory and opted-in credit. Link the invited test accounts separately and verify that two keys for one account cannot approve each other. Check the cache bypass, the host and origin forwarded by the real proxy and the absence of request bodies or keys from logs. Exercise invite, import, worker claim, private synthetic upload, reviewer download, self-review denial, return, resubmission and acceptance. Verify that a different ordinary member cannot read the result. Confirm that reopening a browser requires a key and that a server restart preserves the queue.
- Decide on retention, storage monitoring, filesystem encryption and backup access before allowing real work. SQLite stores private C++ and returned attempts in plaintext. Back up through the SQLite online backup mechanism or with the service stopped and all files preserved. This design expects one active instance and local disk. Do not share an SQLite database over network storage.
- If a deployment check fails, restore the previous web and proxy configuration, validate it and reload. Stop only `callscope-hub`. Keep its database and journals intact for offline inspection. Do not alter unrelated services, the original local viewer or desktop queues.

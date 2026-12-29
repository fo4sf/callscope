// Shared loopback fixture for the Hub and private verifier.
// Disposable identities, one isolated database per test and no external service.
"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const { mkdtempSync, rmSync, readFileSync, readdirSync } = require("node:fs");
const { request } = require("node:http");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const { createInterface } = require("node:readline");


assert.ok(process.env.CALLSCOPE_HUB_BIN, "Set CALLSCOPE_HUB_BIN to the built callscope-hub");
const binary = resolve(process.env.CALLSCOPE_HUB_BIN);
async function fixture(t, leaseSeconds = 1800, extra = []) {
  const cwd = mkdtempSync(join(tmpdir(), "callscope-hub-"));
  const options = { cwd, windowsHide: true };
  let child, port;
  const github = await require("./github_fixture.cjs").githubFixture(t);
  const output = [];
  function assertNoTokens() {
    const files = readdirSync(cwd).filter(name => name.startsWith("queue.sqlite3"));
    assert.ok(files.length);
    const artifacts = [Buffer.concat(output), ...files.map(name => readFileSync(join(cwd, name)))];
    assert.ok(github.issued.length);
    for (const token of github.issued) {
      for (const data of artifacts) {
        assert.ok(!data.includes(token) && !data.includes(Buffer.from(token, "utf16le")),
          "GitHub access token persisted in a database file or Hub output");
      }
    }
  }

  async function stop() {
    if (!child || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
    const closed = once(child, "close");
    child.kill("SIGTERM");
    const timer = setTimeout(() => child.kill("SIGKILL"), 15_000);
    try { return await closed; } finally { clearTimeout(timer); }
  }
  t.after(async () => {
    await stop();
    rmSync(cwd, { recursive: true, force: true, maxRetries: 5 });
  });

  function cli(op, ...args) {
    return execFileSync(binary, [op, "--db", "queue.sqlite3", ...args], {
      ...options, encoding: "utf8", timeout: 10_000,
    });
  }
  async function start() {
    child = spawn(binary, ["serve", "--db", "queue.sqlite3", "--port", "0",
      "--lease-seconds", String(leaseSeconds), ...github.args, ...extra], { ...options, stdio: ["ignore", "pipe", "pipe"] });
    child.stdout.on("data", chunk => output.push(chunk));
    child.stderr.on("data", chunk => output.push(chunk));
    const reader = createInterface({ input: child.stdout });
    const json = await new Promise((done, reject) => {
      const timer = setTimeout(() => reject(new Error("board did not start")), 10_000);
      const ready = line => { clearTimeout(timer); done(line); };
      const failed = err => { clearTimeout(timer); reject(err); };
      child.once("error", failed);
      reader.once("line", ready);
      reader.once("close", () => failed(new Error("board closed before start")));
    });
    const { url } = JSON.parse(json);
    assert.match(url, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/work\/$/);
    port = Number(new URL(url).port);
    assert.ok(port > 0);
  }

  // Use a direct loopback request without a proxy or redirect. Never log an invite key.
  function api(op, key, body, expected = 200, extraHeaders = {}) {
    // Only this test client supplies a model automatically. The deployed API requires one.
    if (op === "submit" && body && !("model" in body)) body = { ...body, model: "none" };
    const headers = { ...extraHeaders };
    if (key) headers.Authorization = "Bearer " + key;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    return new Promise((done, reject) => {
      const req = request({
        hostname: "127.0.0.1", port, path: "/work/api/" + op, headers,
        method: body === undefined ? "GET" : "POST", agent: false,
        signal: AbortSignal.timeout(10_000),
      }, res => {
        let data = "";
        res.setEncoding("utf8");
        res.on("error", reject);
        res.on("data", chunk => { data += chunk; });
        res.on("end", () => {
          try {
            const status = res.statusCode;
            const object = JSON.parse(data);
            if (expected === "denied") {
              assert.ok(status >= 400 && status < 500, op + " expected refusal, received " + status);
            } else if (Array.isArray(expected)) {
              assert.ok(expected.includes(status), op + " HTTP " + status);
            } else {
              assert.equal(status, expected, op + " HTTP " + status);
            }
            if (status >= 400) assert.equal(typeof object.error, "string");
            assert.match(res.headers["cache-control"], /no-store/);
            assert.ok(!key || !data.includes(key), "response must not echo a credential");
            done(object);
          } catch (e) { reject(e); }
        });
      });
      req.on("error", reject);
      req.end(JSON.stringify(body));
    });
  }

  cli("init", "--project", "demo");
  function invite(id, role) {
    const reply = JSON.parse(cli("invite", "--id", id, "--role", role));
    assert.equal(reply.id, id);
    assert.equal(reply.role, role);
    assert.ok(reply.key);
    return reply.key;
  }
  const admin = invite("manager", "admin");
  const worker = invite("solver", "agent");
  const peer = invite("peer", "reviewer");
  async function link(key, id, login, visible = false, expected = 200) {
    const { user_code, flow } = await api("github-start", key, {});
    github.approve(user_code, id, login);
    const reply = await api("github-poll", key, { flow, visible }, expected);
    if (expected === 200) assert.equal(reply.pending, false);
    return reply;
  }
  async function inviteLinked(name, role, id, login, visible = false) {
    const key = invite(name, role);
    await link(key, id, login, visible);
    return key;
  }
  async function joinAs(id, login, options = {}, expected = 200) {
    const { user_code, flow } = await api("join-start", null, {});
    assert.deepEqual(await api("join-poll", null, { flow }), { pending: true });
    github.approve(user_code, id, login);
    return api("join-poll", null, { flow, ...options }, expected);
  }
  await start();
  await link(admin, 101, "demo-a", true);
  await link(worker, 102, "demo-b", true);
  await link(peer, 103, "demo-c", true);
  return { api, admin, worker, peer, cli, invite, inviteLinked, link, join: joinAs, github, assertNoTokens, stop, origin: "http://127.0.0.1:" + port, restart: async () => { await stop(); await start(); } };
}

module.exports = { fixture };

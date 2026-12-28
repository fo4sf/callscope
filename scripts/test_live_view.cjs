// Run with node --test scripts/test_live_view.cjs. No browser, server or package install.
"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const { setImmediate: nextTurn } = require("node:timers/promises");
const vm = require("node:vm");

// Run the embedded client itself. Expose the closure's state only in the test VM.
const path = join(__dirname, "../crates/export/src/live_view.rs");
const source = readFileSync(path, "utf8");
const script = source.match(/const LIVE_SCRIPT: &str = r###"([\s\S]*?)"###;/);
assert.ok(script, "expected the embedded LIVE_SCRIPT");
const client = new vm.Script(script[1].replace(/\}\)\(\);\s*$/, [
  "globalThis.page = { state, matchesFilter, compareSnapshotRows,",
  "  connectSSE, refreshAll, openDrawer };",
  "})();",
].join("\n")), { filename: "live_view.rs:LIVE_SCRIPT" });

function setup() {
  const nodes = new Map();
  const pending = [];
  let stream, poll, visibilityChange;

  function getElementById(id) {
    if (!nodes.has(id)) {
      nodes.set(id, {
        textContent: "", dataset: {}, style: {},
        classList: { add() {}, remove() {}, toggle() {} },
        setAttribute() {},
        querySelectorAll: () => [],
      });
    }
    return nodes.get(id);
  }

  // Start hidden so each test can control the first connection and all replies.
  const document = {
    hidden: true,
    body: { dataset: { mode: "live" } },
    getElementById,
    querySelectorAll: () => [],
    addEventListener(name, callback) {
      if (name === "visibilitychange") visibilityChange = callback;
    },
  };
  const context = {
    document, URLSearchParams,
    window: { addEventListener() {} },
    EventSource: class {
      constructor() { stream = this; }
      addEventListener(name, callback) { this[name] = callback; }
      close() {}
    },
    setTimeout() {},
    clearTimeout() {},
    setInterval(callback) { poll = callback; return 1; },
    clearInterval() { poll = null; },
    // Deliberately allow late replies, even when cancellation isn't available.
    fetch(url) {
      return new Promise(resolve => pending.push({ url, resolve }));
    },
  };
  client.runInNewContext(context);
  document.hidden = false;

  const take = () => pending.splice(0);
  function reply(revision, name, requests = take()) {
    const row = { rva: 1, rva_hex: "0x1", name, status: "near_miss" };
    for (const { url, resolve } of requests) {
      let data;
      if (url === "/api/overview") data = { revision, binary_name: name };
      else if (url.startsWith("/api/functions?")) data = { rows: [row], total: 1 };
      else if (url.startsWith("/api/feed?")) data = { events: [row] };
      else if (url.startsWith("/api/function/")) data = row;
      else assert.fail("Unexpected request " + url);
      resolve({ ok: true, json: async () => data });
    }
  }

  const update = revision => stream.update({ data: JSON.stringify({ revision }) });
  async function publish(revision, name) {
    const refresh = update(revision);
    reply(revision, name);
    await refresh;
    assert.equal(context.page.state.revision, revision);
    assert.equal(context.page.state.overview.binary_name, name);
  }

  return {
    ...context.page, getElementById, take, reply, update, publish,
    open: () => stream.onopen(),
    error: () => stream.onerror(),
    poll: () => poll(),
    hide(hidden) {
      document.hidden = hidden;
      visibilityChange();
    },
  };
}

async function connectedPage() {
  const page = setup();
  page.connectSSE();
  page.open();
  await page.publish(7, "initial");
  return page;
}

test("snapshot cause counts include only nonmatches and failures", () => {
  const { state, matchesFilter } = setup();
  state.causeFilter = "reg_alloc";
  const statuses = [
    "near_miss", "decompiled", "failed", "unstarted", "byte_exact",
    "build_error", "equiv_nonmatching", "in_progress", "byte_exact_asm",
  ];
  const visible = statuses.filter(status => matchesFilter({ status, diff_cause: "reg_alloc" }));
  assert.deepEqual(visible, ["near_miss", "failed", "build_error", "equiv_nonmatching"]);
  assert.equal(matchesFilter({ status: "near_miss", diff_cause: "other" }), false);
});

test("snapshot search uses the API's six fields independently and folds only ASCII", () => {
  const { state, matchesFilter } = setup();
  const row = {
    name: "ÄBeta", class_name: "Zoo", status: "near_miss", diff_cause: "reg_alloc",
    rva_hex: "0x1", va_hex: "0x1234", agent: "Tester", tool: "myTool", map_confidence: "confirmed",
  };
  for (const q of ["0x1", "ÄBETA", "Zoo", "NEAR_MISS", "REG_alloc", "tester"]) {
    state.search = q;
    assert.equal(matchesFilter(row), true, q);
  }
  for (const q of ["0x1234", "myTool", "confirmed", "äbeta", "Zoo near_miss"]) {
    state.search = q;
    assert.equal(matchesFilter(row), false, q);
  }
});

test("snapshot sort preserves Rust optional and Unicode ordering and breaks ties by RVA", () => {
  const { state, compareSnapshotRows } = setup();
  const rows = [
    { rva: 9, name: "NAME", class_name: "alpha" },
    { rva: 8, name: "name", class_name: "Zoo" },
    { rva: 5, name: "Beta", class_name: "" },
    { rva: 7, name: "BETA" },
    { rva: 6, name: "beta", class_name: "\u{1F31F}" },
    { rva: 4, name: "beta", class_name: "\uE000" },
  ];
  function order(key, direction) {
    state.sortKey = key;
    state.sortDir = direction;
    return rows.slice().sort(compareSnapshotRows).map(row => row.rva);
  }
  assert.deepEqual(order("class", "asc"), [7, 5, 8, 9, 4, 6]);
  assert.deepEqual(order("name", "desc"), [8, 9, 4, 5, 6, 7]);
});

for (const revision of [1, 7]) {
  test("SSE reconnect at revision " + revision + " rejects old requests and drawer details", async () => {
    const page = await connectedPage();
    const old = [page.refreshAll(), page.openDrawer("0x1")];
    const delayed = page.take();
    assert.equal(delayed.length, 4);

    page.error();
    page.open();
    await page.publish(revision, "fresh");
    page.reply(99, "stale", delayed);
    await Promise.all(old);

    assert.equal(page.state.revision, revision);
    assert.equal(page.state.overview.binary_name, "fresh");
    assert.equal(page.state.feed[0].name, "fresh");
    assert.equal(page.state.functions[0].name, "fresh");
    assert.equal(page.state.drawerOpen, false);
    assert.notEqual(page.getElementById("drw-name").textContent, "stale");
    for (const duplicate of [revision, revision - 1]) {
      const update = page.update(duplicate);
      assert.equal(page.take().length, 0);
      await update;
    }
  });
}

test("a second open resyncs even when no fallback poll ran", async () => {
  const page = await connectedPage();
  page.open();
  await page.publish(1, "restarted");
  assert.equal(page.state.revision, 1);
});

test("polling accepts a reset and ignores a late response after SSE resumes", async () => {
  const page = await connectedPage();
  page.error();
  const first = page.poll();
  page.reply(1, "poll");
  await nextTurn(); // The overview triggers the table and feed requests.
  page.reply(1, "poll");
  await first;
  assert.equal(page.state.overview.binary_name, "poll");

  const old = page.poll();
  const delayed = page.take();
  assert.equal(delayed.length, 1);
  page.open();
  await page.publish(1, "fresh");
  page.reply(22, "stale", delayed);
  await nextTurn();
  assert.equal(page.take().length, 0);
  await old;
  assert.equal(page.state.overview.binary_name, "fresh");
});

test("a hidden tab discards outstanding replies and accepts a restarted server on resume", async () => {
  const page = await connectedPage();
  const old = [page.refreshAll(), page.openDrawer("0x1")];
  page.hide(true);
  page.reply(9, "stale");
  await Promise.all(old);
  assert.equal(page.state.drawerOpen, false);
  assert.equal(page.state.overview.binary_name, "initial");

  page.hide(false);
  page.reply(1, "fresh");
  await nextTurn();
  page.open();
  await page.update(1);
  assert.equal(page.state.revision, 1);
  assert.equal(page.state.overview.binary_name, "fresh");
});

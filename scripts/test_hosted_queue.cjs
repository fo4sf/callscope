// Set CALLSCOPE_HUB_BIN to a built callscope-hub, then run node --test scripts/test_hosted_queue.cjs.
// Disposable identities, one isolated database per test and no external service.
"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const test = require("node:test");

assert.ok(process.env.CALLSCOPE_HUB_BIN, "Set CALLSCOPE_HUB_BIN to the built callscope-hub");
const binary = resolve(process.env.CALLSCOPE_HUB_BIN);
const first = { id: "alpha-private", bytes: 160 };
const second = { id: "beta-private", bytes: 256 };
const pin = "a1".repeat(32);
const otherPin = "b2".repeat(32);

const { fixture } = require("./hub_fixture.cjs");

test("anonymous progress, invite checks, metadata-only imports and batch rollback", async t => {
  const { api, admin, worker } = await fixture(t);
  const batch = { functions: [first] };
  await api("board", "invalid-invitation", undefined, 401);
  await api("next", null, {}, 401);
  await api("import", worker, batch, 403);
  await api("import", admin, { functions: [{ ...first, source: "unwanted" }] }, 400);
  await api("import", admin, { functions: [{ ...first, bytes: 0 }] }, "denied");
  await api("import", admin, { functions: [{ ...first, id: "folder/file" }] }, "denied");
  assert.equal((await api("import", admin, batch)).added, 1);
  await api("import", admin, { functions: [second, { ...first, bytes: 1 }] }, "denied");

  const board = await api("board", worker);
  assert.deepEqual(board.me, { id: "solver", role: "agent" });
  assert.equal(board.tasks.length, 1);
  assert.equal(board.tasks[0].id, first.id);
  assert.equal(board.tasks[0].bytes, first.bytes);
  assert.equal(board.tasks[0].status, "ready");
  assert.equal(board.lease_seconds, 1800);
  const visitor = await api("board");
  assert.deepEqual(visitor, { accounts: [], models: [], counts: { accepted: 0, bytes: first.bytes, accepted_bytes: 0, total: 1 } });
  assert.ok(!JSON.stringify(visitor).includes(first.id));
});

test("racing agents get one lease, resume it, renew, release and fence the old token", async t => {
  const { api, admin, worker, peer } = await fixture(t);
  await api("import", admin, { functions: [first, second] });
  const { id } = first;
  const keys = [worker, peer];
  const results = await Promise.all(keys.map(key => api("claim", key, { id }, [200, 409])));
  assert.equal(results.filter(r => r.task).length, 1);
  const winner = results.findIndex(r => r.task);
  const loser = 1 - winner;
  assert.equal(typeof results[loser].error, "string");
  const key = keys[winner];
  const task = results[winner].task;
  assert.equal(task.status, "claimed");
  assert.equal(task.id, id);
  const fence = { id, token: task.token };
  assert.ok(Number.isSafeInteger(fence.token));
  const resumed = (await api("next", key, {})).task;
  assert.equal(resumed.id, id);
  assert.equal(resumed.token, fence.token);
  await api("release", keys[loser], fence, "denied");
  await api("renew", keys[loser], fence, "denied");
  await api("submit", keys[loser], { ...fence, reference: "unowned" }, "denied");
  const renewed = (await api("renew", key, fence)).task;
  assert.ok(renewed.expires_at >= task.expires_at);
  await api("release", key, fence);
  const retry = (await api("claim", key, { id })).task;
  assert.notEqual(retry.token, fence.token);
  await api("release", key, fence, "denied");
  const counts = (await api("board", worker)).counts;
  assert.equal(counts.claimed, 1);
  assert.equal(counts.ready, 1);
});

test("a submission needs a different reviewer and remains private through return and acceptance", async t => {
  const { api, admin, peer, worker } = await fixture(t);
  await api("import", admin, { functions: [first] });
  const { id, token } = (await api("next", peer, {})).task;
  const claim = { id, token };
  const reference = "evidence-private";
  await api("submit", peer, { ...claim, reference: "folder/file" }, "denied");
  await api("submit", peer, { ...claim, reference, binary: "unwanted" }, 400);
  await api("submit", peer, { ...claim, reference });
  const pending = await api("board", admin);
  assert.equal(pending.tasks[0].reference, reference);
  assert.equal(pending.counts.submitted, 1);
  assert.equal(pending.counts.accepted_bytes, 0);
  await api("accept", peer, claim, "denied");
  await api("return", peer, { ...claim, reason: "Try again" }, "denied");
  await api("accept", worker, claim, 403);
  await api("return", admin, { ...claim, reason: "Try again" });
  const again = (await api("next", peer, {})).task;
  assert.notEqual(again.token, token);
  const revised = { id, token: again.token };
  await api("submit", peer, { ...revised, reference: "revision-private" });
  await api("accept", admin, claim, "denied");
  const accepted = (await api("accept", admin, revised)).task;
  assert.equal(accepted.status, "accepted");
  assert.equal(accepted.reviewer, "manager");
  assert.equal((await api("next", worker, {})).task, null);

  const visitor = await api("board");
  assert.deepEqual(Object.keys(visitor).sort(), ["accounts","counts","models"]);
  assert.equal(visitor.counts.accepted, 1);
  assert.equal(visitor.counts.accepted_bytes, first.bytes);
  assert.doesNotMatch(JSON.stringify(visitor), /peer|manager|private|reference|token|exact/);
});

test("state survives restart, revoked invites fail immediately and stay revoked", async t => {
  const { api, admin, worker, cli, restart } = await fixture(t);
  await api("import", admin, { functions: [first] });
  const original = (await api("next", worker, {})).task;
  await restart();
  const task = (await api("board", worker)).tasks[0];
  assert.equal(task.id, first.id);
  assert.equal(task.owner, "solver");
  assert.equal(task.token, original.token);
  cli("revoke", "--id", "solver");
  await api("board", worker, undefined, 401);
  await api("release", worker, { id: first.id, token: original.token }, 401);
  await restart();
  await api("board", worker, undefined, 401);
  assert.equal((await api("board", admin)).counts.total, 1);
});

test("a C++ attachment stays private, bound to the reviewed attempt and survives restart", async t => {
  const { api, admin, worker, peer, cli, restart } = await fixture(t);
  const observer = JSON.parse(cli("invite", "--id", "observer", "--role", "agent")).key;
  await api("import", admin, {functions:[first]});
  const {id,token} = (await api("next", worker, {})).task;
  const claim = {id,token};
  const reference = "r-synthetic";
  for (const source of ["", "   ", "unit\x00text", "A".repeat(262145), "\u03bb".repeat(131073)]) {
    await api("submit", worker, {...claim,reference,source}, "denied");
  }
  const source = "// fixture <b>text</b> \u03bb\r\nint plus_one(int x) { return x + 1; }\r\n";
  const expected = require("node:crypto").createHash("sha256").update(source).digest("hex");
  const reply = await api("submit", worker, {...claim,reference,source});
  assert.equal(reply.task.source_sha256,expected);
  assert.ok(!JSON.stringify(reply).includes("plus_one"));
  await restart();
  for (const identity of [null, observer, worker, peer, admin]) {
    const board = JSON.stringify(await api("board",identity));
    assert.ok(!board.includes("plus_one"));
    if (!identity || identity === observer) {
      assert.ok(!board.includes(reference) && !board.includes(expected));
      await api("source",identity,claim,"denied");
    } else {
      const view = await api("source",identity,claim);
      assert.equal(view.source,source);
      assert.equal(view.sha256,expected);
    }
  }
  await api("source",peer,{id,token:token+1},"denied");
  await api("source",peer,{id:second.id,token},"denied");
  await api("return", peer, { ...claim, reason: "Try again" });
  const next = (await api("next",observer,{})).task;
  assert.notEqual(next.token,token);
  assert.equal(next.source_sha256,null);
  await api("source",observer,claim,"denied");
  assert.equal((await api("source",peer,claim)).sha256,expected);
  cli("revoke","--id","solver");
  await api("source",worker,claim,401);
});

test("cross-origin and query-string requests are refused; key rotation preserves identity", async t => {
  const { api, worker, cli } = await fixture(t);
  await api("next", worker, {}, 403, { Origin:"https://example.org" });
  await api("board", worker, undefined, 403, { Host:"example.org" });
  await api("board?key=unwanted", null, undefined, 400);
  const key = JSON.parse(cli("rotate","--id","solver")).key;
  await api("board", worker, undefined, 401);
  assert.equal((await api("board",key)).me.id,"solver");
});

test("verification requires source at submission, fences rotated keys and skips historical work", async t => {
  const { api, admin, worker, peer, cli } = await fixture(t);
  await api("import", admin, { functions: [first, second] });
  const submit = async source => {
    const { id, token } = (await api("next", worker, {})).task;
    const { task } = await api("submit", worker, { id, token, reference: "fixture", source });
    return { id, token, verification: task.verification };
  };
  assert.equal((await api("board", worker)).verification_enabled, false);
  const manual = await submit("int old_source(){return 1;}");
  assert.equal(manual.verification, null);
  const original = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  assert.throws(() => cli("enable-verification", "--pin", otherPin));
  assert.equal((await api("board", worker)).verification_enabled, true);
  const { id, token } = (await api("next", worker, {})).task;
  for (const source of [undefined, null, "", "   "]) {
    const reply = await api("submit", worker, { id, token, reference: "fixture", source }, 400);
    assert.match(reply.error, /source/);
  }
  assert.deepEqual(await api("verify-next", original, { pin }), { job: null });
  await api("return", peer, { id: manual.id, token: manual.token, reason: "Try again" });
  const { task } = await api("submit", worker, { id, token, reference: "fixture", source: "int new_source(){return 2;}" });
  assert.equal(task.verification, "queued");
  const take = async key => (await api("verify-next", key, { pin })).job;
  const job = await take(original);
  assert.equal(job.token, token);
  const feedback = { pin, id, token, source_sha256: job.source_sha256, lease: job.lease, outcome: "exact" };
  const rotated = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("verify-next", original, { pin }, 401);
  await api("verify-finish", original, feedback, 401);
  const retry = await take(rotated);
  assert.notEqual(retry.lease, job.lease);
  await api("verify-finish", rotated, feedback, 409);
  assert.deepEqual(JSON.parse(cli("disable-verification")), { enabled: false });
  assert.throws(() => cli("enable-verification", "--pin", otherPin));
  await api("verify-finish", rotated, { ...feedback, lease: retry.lease }, 401);
  await api("accept", peer, { id, token }, 409);
  const resumed = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  const last = await take(resumed);
  await api("return", peer, { id, token, reason: "Please revise" });
  await api("verify-finish", resumed, { ...feedback, lease: last.lease }, 409);
  assert.equal(await take(resumed), null);
});

test("adding functions replaces the pin once, keeps claims and accepted work and checks the rest again", async t => {
  const { api, admin, worker, peer, cli } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first, second] });
  const sent = [];
  for (let i = 0; i < 2; i++) {
    const { id, token } = (await api("next", worker, {})).task;
    await api("submit", worker, { id, token, reference: "fixture", source: `int source${i}(){return ${i};}` });
    const { job } = await api("verify-next", verifier, { pin });
    await api("verify-finish", verifier, { pin, id, token, source_sha256: job.source_sha256, lease: job.lease, outcome: "exact" });
    sent.push({ id, token });
  }
  await api("accept", peer, sent[0]);
  for (const [from, to] of [[otherPin, pin], [pin, pin], [otherPin, otherPin], [pin, "x"]]) {
    assert.throws(() => cli("extend-verification", "--from", from, "--pin", to));
  }
  assert.throws(() => cli("extend-verification", "--pin", otherPin));
  assert.deepEqual(JSON.parse(cli("extend-verification", "--from", pin, "--pin", otherPin)), { extended: true, checked_again: 1 });
  assert.throws(() => cli("extend-verification", "--from", otherPin, "--pin", pin));
  await api("import", admin, { functions: [["added-later", 9]] });
  const view = await api("board", worker);
  const state = id => { const row = view.tasks.find(r => r.id === id); return [row.status, row.verification]; };
  assert.deepEqual(state(sent[0].id), ["accepted", "exact"]);
  assert.deepEqual(state(sent[1].id), ["submitted", "queued"]);
  assert.deepEqual(state("added-later"), ["ready", null]);
  await api("accept", peer, sent[1], 409);
  await api("verify-next", verifier, { pin }, 403);
  const { job } = await api("verify-next", verifier, { pin: otherPin });
  assert.equal(job.id, sent[1].id);
  await api("verify-finish", verifier, { pin: otherPin, ...sent[1], source_sha256: job.source_sha256, lease: job.lease, outcome: "exact" });
  await api("accept", peer, sent[1]);
});

test("worker-only leases bind exact source and gate independent review without public result leakage", async t => {
  const { api, admin, worker, peer, cli, restart } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  const observer = JSON.parse(cli("invite", "--id", "observer", "--role", "agent")).key;
  const source = "// synthetic π\r\nint private_test(){return 3;}\n";
  const source_sha256 = require("node:crypto").createHash("sha256").update(source).digest("hex");
  const reference = "submission-private";
  await api("import", admin, { functions: [first] });
  const { id, token } = (await api("next", worker, {})).task;
  const claim = { id, token };
  await api("submit", worker, { ...claim, reference, source });
  const before = await api("board");
  assert.deepEqual(before, { accounts: [], models: [], counts: { total: 1, bytes: first.bytes, accepted: 0, accepted_bytes: 0 } });
  assert.ok(!("verification_enabled" in before));
  assert.ok(!JSON.stringify(before).includes(pin));
  await api("board", verifier, undefined, 401);
  await api("next", verifier, {}, 401);
  await api("source", verifier, claim, 401);
  await api("accept", verifier, claim, 401);
  await api("verify-next", null, {}, 401);
  await api("verify-next", verifier, { id }, 400);
  await api("verify-next", verifier, {}, 400);
  await api("verify-next", verifier, { pin: otherPin }, 403);
  assert.equal((await api("board", worker)).tasks[0].verification, "queued");
  for (const identity of [worker, peer, admin]) {
    await api("verify-next", identity, {}, 403);
    await api("verify-finish", identity, {}, 403);
  }
  await api("accept", peer, claim, 409);
  const leases = await Promise.all([1, 2].map(() => api("verify-next", verifier, { pin })));
  const claimed = leases.filter(reply => reply.job);
  assert.equal(claimed.length, 1);
  const { job } = claimed[0];
  assert.match(job.lease, /^[0-9a-f]{32}$/);
  assert.deepEqual(job, { ...claim, project: "demo", bytes: first.bytes, source_sha256, source, lease: job.lease });
  assert.equal((await api("board", worker)).tasks[0].verification, "running");
  const finish = { pin, ...claim, source_sha256, lease: job.lease, outcome: "exact" };
  await api("verify-finish", verifier, { ...finish, pin: otherPin }, 403);
  await api("verify-finish", verifier, { ...finish, pin: undefined }, 400);
  await api("verify-finish", verifier, { ...finish, detail: "private diagnostic" }, 400);
  await api("verify-finish", verifier, { ...finish, outcome: "accepted" }, 400);
  for (const bad of [{ id: second.id }, { token: token+1 }, { source_sha256: "0".repeat(64) }]) {
    await api("verify-finish", verifier, { ...finish, ...bad }, 409);
  }
  await restart();
  assert.deepEqual(await api("verify-finish", verifier, finish), { ok: true });
  await api("verify-finish", verifier, { ...finish, outcome: "mismatch" }, 409);
  const after = await api("board");
  assert.deepEqual(after, before);
  assert.doesNotMatch(JSON.stringify(after), /exact|private|token|verification|sha256/);
  for (const identity of [observer, worker, peer, admin]) {
    const board = await api("board", identity);
    const serialized = JSON.stringify(board);
    assert.ok(!serialized.includes(pin));
    assert.ok(!serialized.includes(job.lease) && !serialized.includes("private_test"));
    if (identity === observer) {
      assert.equal(board.tasks[0].verification, null);
      assert.ok(!serialized.includes(reference) && !serialized.includes(source_sha256));
      assert.ok(!serialized.includes("exact"));
      assert.equal(board.machine_exact, undefined);
    } else {
      assert.equal(board.tasks[0].verification, "exact");
      assert.equal(board.tasks[0].source_sha256, source_sha256);
      if (identity === worker) {
        assert.deepEqual(board.machine_exact, {functions: 1, bytes: first.bytes});
      } else {
        assert.equal(board.machine_exact, undefined);
      }
    }
  }
  assert.equal((await api("accept", peer, claim)).task.verification, "exact");
  assert.equal((await api("board")).counts.accepted, 1);
});

test("an author can revise a mismatch, unsupported submission or compile error atomically, preserving the previous source", async t => {
  const { api, admin, worker, peer, cli } = await fixture(t);
  let verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first, second] });
  cli("limits", "--claims", "1");
  const { id } = first;
  let token = (await api("claim", worker, { id })).task.token;
  for (const outcome of ["mismatch", "compile_error", "unsupported", "exact"]) {
    const claim = { id, token };
    const source = "int sample(){return " + token + ";}";
    await api("submit", worker, { ...claim, reference: "fixture", source });
    await api("revise", worker, claim, 409);
    const { job } = await api("verify-next", verifier, { pin });
    assert.equal(job.token, token);
    await api("revise", worker, claim, 409);
    const result = { pin, ...claim, lease: job.lease, source_sha256: job.source_sha256, outcome };
    await api("verify-finish", verifier, result);
    if (outcome === "exact") {
      await api("revise", worker, claim, 409);
      await api("accept", peer, claim);
      break;
    }
    await api("revise", null, claim, 401);
    await api("revise", verifier, claim, 401);
    await api("revise", peer, claim, 409);
    await api("revise", admin, claim, 409);
    await api("revise", worker, { ...claim, source }, 400);
    const other = (await api("next", worker, {})).task;
    await api("revise", worker, claim, 409);
    const previous = (await api("board", worker)).tasks[0];
    assert.equal(previous.status, "submitted");
    assert.equal(previous.verification, outcome);
    assert.equal(previous.token, token);
    await api("release", worker, { id: other.id, token: other.token });
    cli("disable-verification");
    await api("revise", worker, claim, 409);
    verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
    const attempts = await Promise.all([1, 2].map(() => api("revise", worker, claim, [200, 409])));
    const winners = attempts.filter(reply => reply.task);
    assert.equal(winners.length, 1);
    const fresh = winners[0].task;
    assert.equal(fresh.status, "claimed");
    assert.equal(fresh.id, id);
    assert.equal(fresh.owner, "solver");
    assert.ok(fresh.token > token);
    assert.ok(fresh.expires_at > (await api("board", worker)).now);
    for (const field of ["reference", "source_sha256", "verification"]) assert.equal(fresh[field], null);
    await api("return", peer, { ...claim, reason: "Try again" }, 409);
    await api("verify-finish", verifier, result, 409);
    assert.equal((await api("source", worker, claim)).source, source);
    assert.equal((await api("source", peer, claim)).sha256, job.source_sha256);
    token = fresh.token;
  }
  assert.equal((await api("board")).counts.accepted, 1);
});

test("manual reference-only and automatic worker errors still require reviewer return", async t => {
  const { api, admin, worker, peer, cli } = await fixture(t);
  await api("import", admin, { functions: [first] });
  for (const outcome of [null, "worker_error"]) {
    const verifier = outcome && JSON.parse(cli("enable-verification", "--pin", pin)).key;
    const { id, token } = (await api("next", worker, {})).task;
    const claim = { id, token };
    const source = outcome ? "int sample(){return 1;}" : undefined;
    await api("submit", worker, { ...claim, reference: "fixture", source });
    if (outcome) {
      const { job } = await api("verify-next", verifier, { pin });
      await api("verify-finish", verifier, { pin, ...claim, lease: job.lease, source_sha256: job.source_sha256, outcome });
    }
    await api("revise", worker, claim, 409);
    await api("return", peer, { ...claim, reason: "Try again" });
  }
});

test("an expired lease reopens, the previous owner cannot submit late", async t => {
  const { api, admin, worker, peer } = await fixture(t, 2);
  await api("import",admin,{functions:[first]});
  const {id,token} = (await api("next",worker,{})).task;
  await new Promise(resolve => setTimeout(resolve,2150));
  assert.equal((await api("board",worker)).counts.ready,1);
  const fresh = (await api("next",peer,{})).task;
  assert.equal(fresh.id,id);
  assert.ok(fresh.token > token);
  await api("submit",worker,{id,token,reference:"old-result"},409);
});

test("a non-hub file cannot be opened or overwritten by initialization", t => {
  const fs = require("node:fs");
  const cwd = mkdtempSync(join(tmpdir(), "callscope-hub-guard-"));
  const file = join(cwd,"other.sqlite3");
  t.after(() => rmSync(cwd,{ recursive:true, force:true, maxRetries:5 }));
  const bytes = Buffer.from("unrelated fixture");
  fs.writeFileSync(file,bytes);
  for (const args of [["init","--project","demo"], ["invite","--id","x","--role","agent"]]) {
    assert.throws(() => execFileSync(binary,[...args,"--db",file],{cwd,windowsHide:true,stdio:"pipe",timeout:5000}));
    assert.deepEqual(fs.readFileSync(file),bytes);
  }
});

test("Linux SIGTERM drains the Hub and exits successfully", { skip: process.platform !== "linux" }, async t => {
  const { api, stop, admin } = await fixture(t);
  await api("import", admin, { functions: [first] });
  assert.deepEqual(await stop(), [0, null]);
});

test("return reasons remain private to the original author and review team across reassignment", async t => {
  const { api, admin, worker, peer, invite, restart } = await fixture(t);
  const other = invite("other", "agent");
  await api("import", admin, { functions: [first] });
  const { id, token } = (await api("next", worker, {})).task;
  const claim = { id, token };
  await api("submit", worker, { ...claim, reference: "sample" });
  for (const reason of [undefined, "", "   ", "\u0000", "x".repeat(1001)]) {
    await api("return", peer, { ...claim, reason }, 400);
  }
  const reason = "✎".repeat(1000);
  await api("return", peer, { ...claim, reason });
  await api("claim", other, { id });
  await restart();
  for (const key of [peer, admin, worker]) {
    const { returns } = await api("return-history", key, claim);
    assert.equal(returns[0].reason, reason);
    assert.deepEqual((await api("board", key)).returns, returns);
  }
  await api("return-history", other, claim, 404);
  await api("return-history", null, claim, 401);
  for (const key of [null, other]) {
    assert.ok(!JSON.stringify(await api("board", key)).includes(reason));
  }
});

test("an account holds several functions up to its claim limit, each with its own token", async t => {
  const { api, admin, worker, peer, cli, restart } = await fixture(t);
  const functions = ["m1", "m2", "m3", "m4"].map(id => ({ id, bytes: 8 }));
  await api("import", admin, { functions });
  assert.deepEqual((await api("board", worker)).claims, { held: 0, limit: 5 });
  assert.equal(JSON.parse(cli("limits", "--claims", "2")).claims, 2);
  const one = (await api("next", worker, {})).task;
  assert.equal((await api("next", worker, {})).task.token, one.token);
  const results = await Promise.all([1, 2, 3].map(() => api("next", worker, { another: true }, [200, 409])));
  const two = results.find(r => r.task).task;
  assert.equal(results.filter(r => r.task).length, 1);
  assert.match(results.find(r => r.error).error, /limit/i);
  assert.notEqual(two.token, one.token);
  await api("claim", worker, { id: "m4" }, 409);
  assert.equal((await api("claim", worker, { id: two.id })).task.token, two.token);
  await api("next", worker, { another: "yes" }, 400);
  await restart();
  assert.deepEqual((await api("board", worker)).claims, { held: 2, limit: 2 });
  assert.equal((await api("board")).claims, undefined);
  assert.deepEqual((await api("board", peer)).claims, { held: 0, limit: 2 });
  await api("renew", worker, { id: one.id, token: two.token }, 409);
  await api("renew", worker, { id: two.id, token: two.token });
  await api("submit", worker, { id: two.id, token: two.token, reference: "r", source: "int f();" });
  assert.equal((await api("claim", worker, { id: "m4" })).task.id, "m4");
  assert.deepEqual((await api("board", worker)).claims, { held: 2, limit: 2 });
});

test("limits survive key rotation and name the exhausted allowance without losing the claim", async t => {
  const { api, admin, worker, peer, cli } = await fixture(t);
  await api("import", admin, { functions: [first, second] });
  cli("limits", "--hourly", "1", "--waiting", "1", "--stored-bytes", "2");
  const { id, token } = (await api("next", worker, {})).task;
  await api("submit", worker, { id, token, reference: "a", source: "π" });
  const rotated = JSON.parse(cli("rotate", "--id", "solver")).key;
  const fresh = (await api("next", rotated, {})).task;
  const body = { id: fresh.id, token: fresh.token, reference: "b", source: "z" };
  assert.match((await api("submit", rotated, body, 429)).error, /hourly/i);
  cli("limits", "--hourly", "3", "--id", "solver");
  assert.match((await api("submit", rotated, body, 429)).error, /waiting/i);
  await api("return", peer, { id, token, reason: "Revise the source" });
  assert.match((await api("submit", rotated, body, 429)).error, /lifetime/i);
  const next = (await api("next", peer, {})).task;
  await api("submit", peer, { id: next.id, token: next.token, reference: "p", source: "π" });
  cli("limits", "--stored-bytes", "3", "--id", "solver");
  assert.equal((await api("submit", rotated, body)).task.status, "submitted");
});

test("handback is verifier-only, fences the previous lease and refunds an attempt", async t => {
  const { api, admin, worker, cli } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first] });
  const { id, token } = (await api("next", worker, {})).task;
  await api("submit", worker, { id, token, reference: "fixture", source: "int f();" });
  for (let i = 0; i < 6; ++i) {
    const { job } = await api("verify-next", verifier, { pin });
    const body = { id, token, pin, lease: job.lease, source_sha256: job.source_sha256 };
    await api("verify-handback", admin, body, 403);
    await api("verify-handback", verifier, { ...body, pin: otherPin }, 403);
    await api("verify-handback", verifier, { ...body, source_sha256: otherPin }, 409);
    await api("verify-handback", verifier, body);
    await api("verify-handback", verifier, body, 409);
    await api("verify-finish", verifier, { ...body, outcome: "exact" }, 409);
  }
  assert.equal((await api("board", worker)).tasks[0].verification, "queued");
});

test("unauthorized POST requests are rejected before a stalled body is read", async t => {
  const { origin, api, worker } = await fixture(t);
  const { request } = require("node:http");
  const invalid = "csh_" + "0".repeat(64);
  const stalled = key => new Promise((resolve, reject) => {
    const headers = { "Content-Type": "application/json", "Content-Length": "2000000" };
    if (key) headers.Authorization = "Bearer " + key;
    const req = request(origin + "/work/api/submit", {
      method: "POST", headers, agent: false, signal: AbortSignal.timeout(5000),
    }, res => {
      res.resume();
      res.once("end", () => resolve([res.statusCode, res.headers.connection]));
    });
    req.on("error", reject);
    req.write("{");
  });
  const pending = Array.from({length: 60}, (_, i) => stalled(i % 2 ? invalid : null));
  const member = api("board", worker);
  for (const result of await Promise.all(pending)) assert.deepEqual(result, [401, "close"]);
  assert.equal((await member).me.id, "solver");
});

test("two uploads share an account allowance and timeout releases it", async t => {
  const { origin, api, worker, peer, inviteLinked } = await fixture(t);
  const other = await inviteLinked("sibling", "agent", 102, "demo-b");
  const { request } = require("node:http");
  const { once } = require("node:events");
  async function start(key) {
    const headers = { Authorization: "Bearer " + key, Expect: "100-continue",
      "Content-Type": "application/json", "Content-Length": 2 };
    const req = request(origin + "/work/api/submit", {
      method: "POST", headers, agent: false, signal: AbortSignal.timeout(16_000),
    });
    const reading = once(req, "continue");
    const result = once(req, "response").then(([res]) => {
      res.resume();
      return res.statusCode;
    });
    req.flushHeaders();
    assert.ok(Array.isArray(await Promise.race([reading, result])), "server did not admit body");
    return { req, result };
  }
  const slow = await start(worker);
  const second = await start(other);
  await api("next", worker, {}, 429);
  await api("next", other, {}, 429);
  await api("next", peer, {});
  second.req.end("{}");
  assert.equal(await second.result, 400);
  await api("next", other, {});
  assert.equal(await slow.result, 408);
  const replacement = await start(other);
  await api("next", worker, {});
  replacement.req.end("{}");
  assert.equal(await replacement.result, 400);
});

test("one linked account shares a sign-in slot across start and poll", async t => {
  const { api, worker, peer, github, inviteLinked } = await fixture(t);
  const other = await inviteLinked("sibling", "agent", 102, "demo-b");
  async function held(path, op, body) {
    const block = github.holdNext(path);
    const pending = api(op, worker, body);
    try {
      await Promise.race([block.entered, pending.then(() => assert.fail("expected provider request"))]);
      await api("github-start", other, {}, 429);
      await api("github-poll", worker, { flow: "test", visible: false }, 429);
      await api("github-start", peer, {});
    } finally {
      block.release();
    }
    return pending;
  }
  const { flow, user_code } = await held("/login/device/code", "github-start", {});
  github.approve(user_code, 102, "demo-b");
  const reply = await held("/user", "github-poll", { flow, visible: false });
  assert.equal(reply.pending, false);
  await api("github-start", other, {});
});

test("public totals refresh after a write and never share a member response", async t => {
  const { api, admin, worker } = await fixture(t);
  await api("import", admin, { functions: [first] });
  assert.equal((await api("board")).counts.total, 1);
  await api("import", admin, { functions: [second] });
  await api("next", worker, {});
  const visitors = Array.from({ length: 60 }, () => api("board"));
  const member = api("board", worker);
  for (const snapshot of await Promise.all(visitors)) {
    assert.deepEqual(snapshot, { accounts: [], models: [], counts: { total: 2, bytes: first.bytes + second.bytes,
      accepted: 0, accepted_bytes: 0 } });
  }
  assert.equal((await member).tasks[0].owner, "solver");
});

test("checker contacts are private, pin-bound and show online, paused, offline and waiting", async t => {
  const { api, admin, worker, cli } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first] });
  const { id, token } = (await api("next", worker, {})).task;
  await api("submit", worker, { id, token, reference: "r", source: "int f();" });
  const board = async () => (await api("board", worker)).checker;
  const snapshot = await api("board");
  assert.deepEqual(snapshot, { accounts: [], models: [], counts: { total: 1, bytes: first.bytes, accepted: 0, accepted_bytes: 0 } });
  await api("verify-status", worker, { pin, paused: false }, 403);
  await api("verify-status", verifier, { pin: otherPin, paused: false }, 403);
  assert.deepEqual(await board(), { state: "offline", last_contact: null, waiting: 1 });
  for (const paused of [true, false]) {
    await api("verify-status", verifier, { pin, paused });
    const checker = await board();
    assert.equal(checker.state, paused ? "paused" : "online");
    assert.ok(checker.last_contact > 0);
    assert.equal(checker.waiting, 1);
    assert.deepEqual(await api("board"), snapshot);
  }
  cli("disable-verification");
  assert.equal((await board()).state, "offline");
});

test("a held result stays private and requires a checker release bound to the same immutable source", async t => {
  const { api, admin, worker, peer, cli, restart } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first, second] });
  cli("limits", "--waiting", "1");
  const { id, token } = (await api("next", worker, {})).task;
  const claim = { id, token };
  await api("submit", worker, { ...claim, reference: "a", source: "int sample();" });
  const take = async (skip = []) => api("verify-next", verifier, { pin, skip });
  const { job } = await take();
  const feedback = { pin, ...claim, lease: job.lease, source_sha256: job.source_sha256 };
  const release = { pin, token, source_sha256: job.source_sha256 };
  await api("verify-renew", worker, feedback, 403);
  await api("verify-renew", verifier, { ...feedback, source_sha256: otherPin }, 409);
  await api("verify-renew", verifier, feedback);
  await api("verify-release", verifier, release, 409);
  assert.deepEqual(await take(), { job: null, leased: 1 });
  await api("verify-finish", verifier, { ...feedback, outcome: "held", detail: "unexpected" }, 400);
  await api("verify-finish", verifier, { ...feedback, outcome: "held" });
  await restart();
  assert.equal((await api("board", worker)).tasks[0].verification, "held");
  assert.equal((await api("board", worker)).checker.waiting, 1);
  await api("verify-renew", verifier, feedback, 409);
  await api("accept", peer, claim, 409);
  await api("revise", worker, claim, 409);
  const other = (await api("next", worker, {})).task;
  await api("submit", worker, { id: other.id, token: other.token, reference: "b", source: "int f();" }, 429);
  assert.deepEqual(await take(), { job: null, leased: 0 });
  await api("verify-release", admin, release, 403);
  await api("verify-release", verifier, { ...release, pin: otherPin }, 403);
  await api("verify-release", verifier, { ...release, source_sha256: otherPin }, 409);
  await api("verify-release", verifier, release);
  await api("verify-release", verifier, release, 409);
  assert.deepEqual(await take([token]), { job: null, leased: 0 });
  const next = (await take()).job;
  assert.notEqual(next.lease, job.lease);
  assert.equal(next.token, token);
  await api("verify-finish", verifier, { ...feedback, lease: next.lease, outcome: "held" });
  await api("return", peer, { ...claim, reason: "Revise" });
  await api("verify-release", verifier, release, 409);
  assert.equal((await api("board", worker)).checker.waiting, 0);
});

test("later work is available after a deferred lease, earlier work is visible to the next drain", async t => {
  const { api, admin, worker, cli } = await fixture(t);
  const verifier = JSON.parse(cli("enable-verification", "--pin", pin)).key;
  await api("import", admin, { functions: [first, second] });
  for (const f of [first, second]) {
    const { id, token } = (await api("next", worker, {})).task;
    await api("submit", worker, { id, token, reference: f.id, source: "int f();" });
  }
  const take = async skip => (await api("verify-next", verifier, { pin, skip })).job;
  const { id, token, lease, source_sha256 } = await take([]);
  await api("verify-handback", verifier, { pin, id, token, lease, source_sha256 });
  assert.equal((await take([token])).id, second.id);
  assert.equal((await take([])).token, token);
});

test("a link requires an invited key and a fresh flow on that key, and can never change numeric identity", async t => {
  const { api, admin, worker, invite, link, github, assertNoTokens, restart } = await fixture(t);
  const extra = invite("another", "agent");
  await api("github-start", null, {}, 401);
  const { user_code, flow } = await api("github-start", extra, {});
  assert.equal(typeof flow, "string");
  assert.ok(flow.length > 16);
  await api("github-poll", worker, { flow, visible: true }, "denied");
  await api("github-poll", extra, { flow, visible: true, id: 100 }, 400);
  assert.deepEqual(await api("github-poll", extra, { flow, visible: true }), { pending: true });
  github.approve(user_code, 104, "demo-d");
  const verified = await api("github-poll", extra, { flow, visible: false });
  assert.deepEqual(verified, { pending: false, login: "demo-d", visible: false });
  await api("github-poll", extra, { flow, visible: true }, "denied");
  await link(extra, 104, "renamed", true);
  await link(extra, 105, "renamed", true, 409);
  assert.deepEqual((await api("board", extra)).account, {login:"renamed",visible:true});
  assert.ok(!JSON.stringify(await api("board", admin)).includes("renamed"));
  assertNoTokens();
  await restart();
  assertNoTokens();
  assert.equal((await api("board", extra)).account.login, "renamed");
});

test("unlinked members and a second key on the author's GitHub account cannot review", async t => {
  const { api, admin, worker, peer, invite, inviteLinked, link, cli } = await fixture(t);
  const alias = await inviteLinked("alias", "reviewer", 102, "demo-b", true);
  const other = invite("unlinked", "reviewer");
  await api("import", admin, { functions: [first, second] });
  const { id, token } = (await api("next", worker, {})).task;
  const claim = { id, token };
  const result = { ...claim, reference: "r" };
  for (const model of [undefined, "", "invalid/path", "x".repeat(65)]) {
    await api("submit", worker, { ...result, model }, 400);
  }
  await api("submit", worker, { ...result, model: "Example-1.2" });
  for (const key of [alias, other]) {
    await api("accept", key, claim, "denied");
    await api("return", key, { ...claim, reason: "Try again" }, "denied");
  }
  assert.equal((await api("board", alias)).tasks[0].independent, false);
  assert.equal((await api("board", other)).tasks[0].reference, null);
  assert.equal((await api("board", peer)).tasks[0].model, "example-1.2");
  const next = (await api("next", other, {})).task;
  const secondResult = { id: next.id, token: next.token, reference: "r2" };
  await api("submit", other, secondResult, 409);
  await link(other, 102, "demo-b", true);
  cli("limits", "--id", "solver", "--hourly", "1");
  assert.match((await api("submit", other, secondResult, 429)).error, /hourly/i);
  await api("accept", peer, claim);
});

test("public totals group opted-in accounts and self-reported models independently, and forget withdrawn consent", async t => {
  const { api, admin, worker, peer, inviteLinked, link } = await fixture(t);
  const hidden = await inviteLinked("hidden", "agent", 201, "quiet");
  const alias = await inviteLinked("alias", "agent", 102, "demo-b", true);
  const tasks = [first, second, { id: "third", bytes: 71 }];
  await api("import", admin, { functions: tasks });
  for (const [key, fn, model] of [[worker, first, "Example"], [alias, second, "none"], [hidden, tasks[2], "hidden-model"]]) {
    const { id, token } = (await api("claim", key, { id: fn.id })).task;
    await api("submit", key, { id, token, model, reference: "test" });
    await api("accept", peer, { id, token });
  }
  const snapshot = await api("board");
  assert.deepEqual(snapshot.accounts, [{ login: "demo-b", functions: 2, bytes: 416 }]);
  assert.deepEqual(snapshot.models, [
    { model:"none", functions:1, bytes:256, self_reported:true },
    { model:"example", functions:1, bytes:160, self_reported:true },
  ]);
  assert.deepEqual(snapshot.counts, { total:3, bytes:487, accepted:2, accepted_bytes:416 });
  assert.equal((await api("board", admin)).counts.accepted, 3);
  assert.doesNotMatch(JSON.stringify(snapshot), /quiet|hidden|third|solver|agent|alias/);
  await link(alias, 102, "demo-b", false);
  assert.deepEqual(await api("board"), {
    accounts: [], models: [], counts: { total:3, bytes:487, accepted:0, accepted_bytes:0 }
  });
});

const open = ["--join", "open"];
const cpp = "int f(){return 1;}";

test("joining is off by default and needs GitHub approval, never a name or role from the visitor", async t => {
  const closed = await fixture(t);
  await closed.api("join-start", null, {}, 404);
  assert.equal((await closed.api("board")).join, undefined);
  const { api, join, github, worker, assertNoTokens } = await fixture(t, 1800, open);
  assert.equal((await api("board")).join, true);
  const { flow, user_code } = await api("join-start", null, {});
  assert.match(flow, /^[0-9a-f]{96}$/);
  for (const bad of ["0".repeat(96), flow.slice(0, 48) + "0".repeat(48), "x"]) await api("join-poll", null, { flow: bad }, 400);
  await api("join-start", worker, {}, 400);
  await api("join-start", null, { role: "admin" }, 400);
  await api("join-poll", null, { flow, role: "admin" }, 400);
  github.approve(user_code, 201, "newcomer");
  // A bad name is refused without spending the approval.
  for (const name of ["Real Name", "web", "a".repeat(25), ""]) await api("join-poll", null, { flow, name }, 400);
  const me = await api("join-poll", null, { flow, name: "helper" });
  assert.match(me.key, /^csh_[0-9a-f]{64}$/);
  assert.match(me.id, /^helper-[0-9a-f]{8}$/);
  await api("join-poll", null, { flow }, 400);
  const board = await api("board", me.key);
  assert.deepEqual(board.me, { id: me.id, role: "agent" });
  assert.deepEqual(board.account, { login: "newcomer", visible: false });
  for (const op of ["import", "briefs"]) await api(op, me.key, op === "import" ? { functions: [first] } : { briefs: [] }, 403);
  assert.ok(!JSON.stringify(await api("board", worker)).includes("newcomer"));
  await join(102, "demo-b", { name: "second" });
  assertNoTokens();
});

test("agents of one GitHub account share its work, limit and briefs but keep separate claims", async t => {
  const { api, admin, peer, cli, join } = await fixture(t, 1800, open);
  await api("import", admin, { functions: ["m1", "m2", "m3", "m4"].map(id => ({ id, bytes: 8 })) });
  cli("limits", "--claims", "2");
  assert.equal((await api("briefs", admin, { briefs: [{ id: "m1", brief: "Return one.", starter: "int f();" }] })).saved, 1);
  await api("briefs", admin, { briefs: [{ id: "unknown", brief: "x", starter: "" }] }, 404);
  const web = await join(301, "person", { browser: true, visible: true });
  const a = await join(301, "person", { name: "a", visible: false });
  const b = await join(301, "person", { name: "b" });
  const other = await join(302, "stranger", { name: "c" });
  assert.deepEqual((await api("board", web.key)).account, { login: "person", visible: true });
  const one = (await api("next", a.key, {})).task, two = (await api("next", b.key, {})).task;
  assert.notEqual(one.id, two.id);
  await api("next", web.key, {}, 409);
  const brief = { id: one.id, token: one.token };
  for (const key of [a.key, web.key, peer]) assert.equal((await api("brief", key, brief)).brief, "Return one.");
  await api("brief", other.key, brief, 404);
  await api("brief", null, brief, 401);
  await api("brief", a.key, { id: two.id, token: two.token }, 404);
  await api("submit", web.key, { ...brief, reference: "r", source: cpp }, 409);
  await api("release", other.key, brief, 409);
  await api("submit", a.key, { ...brief, reference: "r", source: cpp });
  const view = await api("board", web.key);
  assert.deepEqual(view.tasks.map(t => t.yours), [true, true, false, false]);
  assert.equal(view.tasks[0].reference, "r");
  assert.deepEqual(view.agents.map(x => [x.id, x.claimed, x.submitted]), [[a.id, 0, 1], [b.id, 1, 0], [web.id, 0, 0]].sort((x, y) => view.agents.findIndex(v => v.id === x[0]) - view.agents.findIndex(v => v.id === y[0])));
  assert.equal((await api("source", web.key, brief)).source, cpp);
  await api("source", other.key, brief, 404);
  const outside = await api("board", other.key);
  assert.equal(outside.tasks[0].reference, null);
  assert.equal(outside.tasks[0].brief, false);
  assert.deepEqual(outside.agents.map(x => x.id), [other.id]);
  // Another key of the same person can never review their work.
  const boss = await api("board", admin);
  assert.equal(boss.tasks[0].independent, true);
  await api("accept", web.key, brief, 403);
  await api("remove-agent", other.key, { id: b.id }, 404);
  await api("remove-agent", web.key, { id: "peer" }, 404);
  await api("remove-agent", web.key, { id: b.id });
  await api("board", b.key, undefined, 401);
  assert.equal((await api("board", web.key)).tasks[1].status, "ready");
  await api("accept", admin, brief);
});

test("one address cannot use up every waiting sign-in, and invited names stay private", async t => {
  const { api, admin, worker, peer, invite, join, github, cli } = await fixture(t, 1800, open);
  const from = ip => ({ "X-Client-Address": ip });
  for (let n = 0; n < 5; ++n) await api("join-start", null, {}, 200, from("203.0.113.7"));
  assert.match((await api("join-start", null, {}, 429, from("203.0.113.7"))).error, /busy/);
  await api("join-start", null, {}, 429, from("::ffff:203.0.113.7"));
  await api("join-start", null, {}, 200, from("203.0.113.8"));
  for (let n = 0; n < 5; ++n) await api("join-start", null, {}, 200, from("2001:db8:1:2::" + n));
  await api("join-start", null, {}, 429, from("2001:db8:1:2:ffff::1"));
  await api("join-start", null, {}, 200, from("2001:db8:1:3::1"));
  await api("import", admin, { functions: [first] });
  const { task } = await api("next", worker, {});
  await api("submit", worker, { id: task.id, token: task.token, reference: "r", source: cpp });
  await api("accept", peer, { id: task.id, token: task.token });
  const stranger = await join(501, "stranger");
  const seen = await api("board", stranger.key);
  assert.equal(seen.tasks[0].status, "accepted");
  assert.deepEqual([seen.tasks[0].owner, seen.tasks[0].reviewer], [null, null]);
  assert.ok(!/solver|"peer|manager/.test(JSON.stringify(seen)));
  assert.equal((await api("board", worker)).tasks[0].reviewer, "peer");
  // Signing in again keeps an earlier public choice unless the person changes it.
  await join(501, "stranger", { browser: true, visible: true });
  const again = await join(501, "stranger", { browser: true });
  assert.equal((await api("board", again.key)).account.visible, true);
  // A block also covers linking an invited key and replacing an old one.
  cli("block", "--id", stranger.id);
  const spare = invite("spare", "agent");
  const { flow, user_code } = await api("github-start", spare, {});
  github.approve(user_code, 501, "stranger");
  await api("github-poll", spare, { flow, visible: false }, 409);
  assert.throws(() => cli("rotate", "--id", stranger.id));
});

test("agents are capped, old browser sessions are reused and a blocked account cannot return", async t => {
  const { api, admin, join, cli } = await fixture(t, 1800, open);
  await api("import", admin, { functions: [first] });
  const agents = [];
  for (let n = 0; n < 10; ++n) agents.push(await join(401, "many", { name: "n" }));
  assert.match((await join(401, "many", { name: "n" }, 409)).error, /10 agents/);
  await api("remove-agent", agents[0].key, { id: agents[1].id });
  await join(401, "many", { name: "n" });
  const browsers = [];
  for (let n = 0; n < 6; ++n) browsers.push(await join(401, "many", { browser: true }));
  assert.equal(new Set(browsers.map(b => b.id)).size, 5);
  let live = 0;
  for (const b of browsers) if ((await api("board", b.key, undefined, [200, 401])).me) ++live;
  assert.equal(live, 5);
  await api("next", agents[0].key, {});
  assert.equal(JSON.parse(cli("block", "--id", agents[0].id)).blocked, true);
  for (const b of [agents[0], agents[5], browsers[5]]) await api("board", b.key, undefined, 401);
  assert.equal((await api("board", admin)).counts.ready, 1);
  assert.match((await join(401, "many", {}, 409)).error, /cannot join/);
  cli("unblock", "--id", agents[0].id);
  await join(401, "many", { name: "back" });
});

// node --test scripts/test_work_board.cjs
// Exercise the embedded browser client without a browser, network or SQLite.
"use strict";
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const html = readFileSync(join(__dirname, "../crates/cli/src/work/board.html"), "utf8");
const client = new vm.Script(html.match(/<script>([\s\S]*?)<\/script>/)[1], { filename: "board.html" });

function setup() {
  class Element {
    constructor(tag) {
      this.tag = tag;
      this.children = [];
      this.textContent = this.value = "";
      this.style = { setProperty() {} };
      this.classList = { add() {}, remove() {} };
    }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) {
      this.children = items;
      if (this.tag === "select") this.value = items[0]?.value ?? "";
    }
    get options() { return this.children; }
    get lastChild() { return this.children.at(-1); }
    querySelectorAll(tag) {
      return this.children.filter(x => x instanceof Element)
        .flatMap(x => x.tag === tag ? [x] : x.querySelectorAll(tag));
    }
    setAttribute() {}
    focus() {}
    showModal() {}
  }
  const elements = new Map([...html.matchAll(/<(\w+)[^>]*\sid="(\w+)"/g)]
    .map(([,tag,id]) => [id,new Element(tag)]));
  const $ = key => elements.get(key);
  const doc = {
    getElementById: $, hidden: false,
    createElement: tag => new Element(tag), createElementNS: (_,tag) => new Element(tag),
    addEventListener(name,cb) { this[name]=cb; }, querySelectorAll() { return []; }
  };
  let tick, reply, now=10000;
  const clock = class extends Date { static now() { return now; } };
  const ctx = vm.createContext({
    document: doc, Date: clock, AbortController, URLSearchParams,
    Option: class { constructor(_,value) { this.value = value; } },
    setTimeout() {}, clearTimeout() {}, setInterval(callback) { tick=callback; },
    fetch: async () => ({ ok:Boolean(reply), json:async () => reply })
  });
  client.runInContext(ctx);
  $("agent").value = "Review";
  ctx.inspect("demo");
  const task={task:"demo", owner:"worker", origin:"pdata", token:7, status:"submitted", verification:"exact"};
  const show = async (changes,queue_version=3) => {
    reply = changes === null ? null : {queue_version, queue:"work.db", cli:"callscope.exe", now:10, events:[], tasks:[{...task,...changes}]};
    await ctx.refresh();
    assert.equal($("live").textContent,reply ? "Live" : "Retrying");
  };
  const choose = op => {
    $("operation").value = op;
    $("operation").onchange();
    for (const input of $("fields").querySelectorAll("input")) input.value=input.name==="flags" ? "" : "my file's name";
    ctx.preview();
  };
  const board = async (changes={}) => {
    if (vm.runInContext("selected",ctx) != null) $("drawer").onclose();
    reply = changes === null ? null : {
      queue_version:3, queue:"D:\\team's queue.db", cli:"D:\\Test Folder\\callscope.exe",
      now:10, events:[], tasks:[], counts:{accepted:2,exact:1,exact_bytes:50,bytes:70},
      agents:[], leaders:[], filtered:0, total:0, ...changes
    };
    await ctx.refresh();
    assert.equal($("live").textContent,reply ? "Live" : "Retrying");
  };
  const goal = (metric,target) => {
    $("goalEdit").onclick();
    $("goalMetric").value=metric;
    $("goalTarget").valueAsNumber=target;
    $("goalEditor").onsubmit({preventDefault(){}});
  };
  return { $,ctx,doc,show,choose,board,goal,advance(ms) { now += ms; tick(); } };
}

test("watch panel tracks reassignment, opens the specific task and keeps stable rows", () => {
  const { $,ctx }=setup();
  const row = {agent:"agent-one",claimed:2,submitted:1,task:"case.1",name:"example",
               expires_at:220,last_at:80,last_action:"claim"};
  const data = {agents:[row],active_agents:1,pending_agents:1,agent_total:1,now:200};
  ctx.assignments(data);
  assert.equal($("watchTotals").textContent,"1 with claims · 1 awaiting review");
  const item=$("watchers").children[0];
  assert.match(item.lastChild.textContent,/Claimed 2m ago · 20s left/);
  ctx.assignments({...data,now:205});
  assert.equal($("watchers").children[0],item);
  assert.match(item.lastChild.textContent,/15s left/);
  item.onclick();
  assert.equal(vm.runInContext("selected",ctx),"case.1");
  ctx.assignments({...data,agents:[{...row,task:"case.2",expires_at:null,claimed:0,last_action:"submit"}],active_agents:0});
  assert.match($("watchers").children[0].lastChild.textContent,/Awaiting review/);
  $("watchers").children[0].onclick();
  assert.equal(vm.runInContext("selected",ctx),"case.2");
  ctx.assignments({agents:[],agent_total:0});
  assert.equal($("watchers").children.length,0);
});

test("tab goal follows queue totals, cannot mutate counts and resets to verified coverage", () => {
  const { $,ctx }=setup();
  const counts=Object.freeze({exact_bytes:80,bytes:1000,exact:1,accepted:4});
  const draw = next => ctx.summary({counts:next,queue:"demo.db",agents:[],queue_version:3,total:10});
  const setGoal = (key,target) => {
    $("goalEdit").onclick();
    $("goalMetric").value=key;
    $("goalTarget").valueAsNumber=target;
    $("goalEditor").onsubmit({preventDefault(){}});
  };
  draw(counts);
  assert.equal($("percent").textContent,"8.0%");
  setGoal("exact",4);
  assert.equal($("percent").textContent,"25.0%");
  assert.equal($("goalStatus").textContent,"3 remaining");
  draw({...counts,exact:5});
  assert.equal($("goalStatus").textContent,"Goal reached");
  assert.equal($("coverage").value,1);
  draw(counts);
  setGoal("accepted",10);
  assert.equal($("percent").textContent,"40.0%");
  setGoal("exact_bytes",100);
  assert.equal($("bytes").textContent,"80 of 100 bytes");
  setGoal("exact_bytes",0);
  $("goalCancel").onclick();
  assert.equal($("bytes").textContent,"80 of 100 bytes");
  $("goalClear").onclick();
  assert.equal($("percent").textContent,"8.0%");
  assert.ok($("goalStatus").hidden);
});

test("applied tab goal prepares a quoted next command for the current agent only", async () => {
  const { $,ctx,board,goal }=setup();
  const copies=[];
  ctx.navigator={clipboard:{writeText:async text => copies.push(text)}};
  await board();
  assert.ok($("goalRun").hidden);
  for (const metric of ["exact_bytes","exact","accepted"]) {
    goal(metric,150);
    assert.ok(!$("goalCopy").disabled);
    assert.equal(copies.length,0);
    await $("goalCopy").onclick();
    assert.equal(copies.pop(),"& 'D:\\Test Folder\\callscope.exe' work next --queue 'D:\\team''s queue.db' --agent 'Review' --goal '"+metric+"' --target 150 --json");
    assert.match($("goalCopied").textContent,/Copied/);
  }
  $("agent").value="agent-two";
  $("agent").oninput();
  assert.match($("goalCommand").textContent,/--agent 'agent-two'/);
  assert.equal($("goalCopied").textContent,"");
  $("goalEdit").onclick();
  assert.ok($("goalRun").hidden);
  assert.equal($("goalCommand").textContent,"");
  $("goalCancel").onclick();
  assert.match($("goalCommand").textContent,/--target 150/);
  $("goalClear").onclick();
  assert.ok($("goalCopy").disabled);
  assert.equal($("goalCommand").textContent,"");
});

test("next command refuses legacy queues, unsafe inputs and missing snapshot paths", async () => {
  const { $,ctx,board,goal }=setup();
  const copies=[];
  ctx.navigator={clipboard:{writeText:async text => copies.push(text)}};
  await board();
  goal("exact_bytes",80);
  for (const agent of ["","a b","worker'","worker\nbad","x".repeat(129)]) {
    $("agent").value=agent;
    await $("goalCopy").onclick();
    assert.ok($("goalCopy").disabled);
    assert.equal($("goalCommand").textContent,"");
  }
  $("agent").value="agent";
  for (const changes of [{queue_version:1},{queue_version:2},{queue_version:null},
      {queue:"unsafe\npath"},{cli:"unsafe\u2019path"},{cli:undefined},{queue:""}]) {
    await board(changes);
    await $("goalCopy").onclick();
    assert.ok($("goalCopy").disabled);
    assert.equal($("goalCommand").textContent,"");
    if (changes.queue_version) assert.match($("versionNotice").textContent,/work upgrade on a backup copy/);
  }
  assert.deepEqual(copies,[]);
});

test("next command clears on stale, hidden or failed snapshots and recovers only after a fresh overview", async () => {
  const { $,ctx,doc,board,goal,show,advance }=setup();
  await board();
  goal("accepted",4);
  const text=$("goalCommand").textContent;
  assert.ok(text);
  advance(6000);
  assert.equal($("goalCommand").textContent,"");
  await board();
  assert.equal($("goalCommand").textContent,text);
  doc.hidden=true;
  doc.visibilitychange();
  assert.ok($("goalCopy").disabled);
  doc.hidden=false;
  doc.visibilitychange();
  assert.equal($("goalCommand").textContent,"");
  await board();
  await board(null);
  assert.equal($("goalCommand").textContent,"");
  await board();
  ctx.inspect("demo");
  await show();
  assert.ok($("goalCopy").disabled);
  await board();
  assert.equal($("goalCommand").textContent,text);
});

test("submission requires recorded replay by the accepting reviewer", async () => {
  const { $,show,choose }=setup();
  await show();
  choose("replay");
  assert.match($("command").textContent,/work replay .* --record --pe 'my file''s name'/);
  choose("accept");
  assert.ok($("copy").disabled);
  await show({replayed_by:"other"});
  assert.ok($("copy").disabled);
  await show({replayed_by:"review"});
  assert.match($("command").textContent,/work accept .* --source 'my file''s name'/);
  await show({replayed_by:null});
  assert.equal($("command").textContent,"");
  $("actor").value = "WORKER";
  choose("replay");
  assert.match($("hint").textContent,/different agent/);
});

test("older queues support read-only replay and replay disagreements block acceptance", async () => {
  const { $,ctx,show,choose }=setup();
  await show({},2);
  assert.deepEqual($("operation").options.map(option => option.value),["replay","return"]);
  choose("replay");
  assert.doesNotMatch($("command").textContent,/ --record/);
  const failed={verification:"exact",replay_status:"mismatch"};
  await show(failed);
  assert.match(ctx.replayStatus(failed),/mismatch/);
  choose("accept");
  assert.ok($("copy").disabled);
});

test("historical acceptance remains read-only and ordinary review earns no credit",async () => {
  const { $,ctx,show,choose }=setup();
  const old={status:"accepted",legacy_exact:1,verification:"exact"};
  await show(old);
  assert.match(ctx.replayStatus(old),/Excluded/);
  choose("replay");
  assert.match($("command").textContent,/work replay /);
  assert.doesNotMatch($("command").textContent,/ --record/);
  await show({verification:"unverified"});
  choose("accept");
  assert.match($("instructions").textContent,/no exact bytes/);
  assert.match($("command").textContent,/work accept /);
});

test("stale and disconnected snapshots disable previews, same lease keeps the draft",async () => {
  const { $,show,choose,advance,doc }=setup();
  await show();
  choose("replay");
  const text = $("command").textContent;
  assert.ok(text);
  advance(6100);
  assert.ok($("copy").disabled);
  assert.equal($("live").textContent,"Stale");
  await show(null);
  assert.equal($("command").textContent,"");
  await show();
  assert.equal($("command").textContent,text);
  doc.hidden=true;
  doc.visibilitychange();
  assert.ok($("copy").disabled);
  doc.hidden=false;
  doc.visibilitychange();
  await show();
  assert.equal($("command").textContent,text);
  await show({token:8});
  assert.equal($("command").textContent,"");
  assert.ok($("copy").disabled);
});

test("evidence references exclude machine-specific paths and parent segments",async () => {
  const { $,show,choose,ctx }=setup();
  $("actor").value="worker";
  await show({status:"claimed",expires_at:60,verification:"unverified"});
  choose("submit");
  const evidence=$("fields").querySelectorAll("input").find(i=>i.name==="evidence");
  for(const name of ["D:\\secret\\x.md","\\\\server\\share","/tmp/out","logs/../x","~/x","~user/ev.md"]) {
    evidence.value=name;
    ctx.preview();
    assert.ok($("copy").disabled);
  }
  evidence.value="worker/session/check.json";
  ctx.preview();
  assert.match($("command").textContent,/worker\/session\/check.json/);
});

test("expiring lease invalidates commands even between polls",async () => {
  const { $,show,advance }=setup();
  $("actor").value="worker";
  await show({status:"claimed",expires_at:11});
  assert.match($("command").textContent,/work renew /);
  advance(1100);
  assert.ok($("copy").disabled);
  assert.match($("hint").textContent,/expired/);
});

test("page navigation rejects out-of-range requests and uses the fixed page size", () => {
  const { $,ctx }=setup();
  const page=$("page");
  page.max=50;
  for(const invalid of [0,51,NaN,1.5]) {
    page.valueAsNumber=invalid;
    page.onchange();
    assert.equal(page.value,1);
  }
  page.valueAsNumber=49;
  page.onchange();
  assert.equal(vm.runInContext("offset",ctx),2400);
});

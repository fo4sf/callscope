// Windows only. Uses generated reference bytes and the operator's local MSVC
// compiler, with a disposable hub database and no external services.
"use strict";
const assert = require("node:assert/strict");
const { fixture } = require("./hub_fixture.cjs");
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const { mkdtempSync, rmSync, writeFileSync, readdirSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const test = require("node:test");
const { setTimeout: wait } = require("node:timers/promises");

assert.equal(process.platform, "win32");
assert.ok(process.env.CALLSCOPE_VERIFIER_BIN && process.env.CALLSCOPE_MSVC_BIN);
const exe = resolve(process.env.CALLSCOPE_VERIFIER_BIN);
const compiler_dir = resolve(process.env.CALLSCOPE_MSVC_BIN);
// The first section has exactly the expected bytes even on the mismatch
// attempt. Only the configured symbol is evidence for this task.
const sibling = 'extern "C" int sibling(int a) {return a+1;}\n';
const good = 'extern "C" int plus_one(int a) {return a+1;}';
const tail = 'extern "C" int other(int); extern "C" int call_other(int a){return other(a);}';
const flags = ["/O2", "/GS-", "/MD", "/EHsc", "/GR", "/W0"];
const normal = {id:"example", offset:0, bytes:4, address:4096, flags, symbol:"plus_one"};
const branch = {id:"external", offset:4, bytes:5, address:4096, flags, symbol:"call_other",
  bindings:{other:4352}};

test("private worker compiles and replays matches, gates review and keeps receipts minimal",
  {timeout:120000}, async t => {
  const {origin, cli, admin, worker, peer, api} = await fixture(t);
  const cwd = mkdtempSync(join(tmpdir(), "verifier demo "));
  const env = {...process.env, TEMP:cwd, TMP:cwd};
  const options = {cwd, env, windowsHide:true, encoding:"utf8", timeout:35000, stdio:"pipe"};
  let child;
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      const closed = once(child, "close");
      child.kill();
      await closed;
    }
    rmSync(cwd, {recursive:true,force:true,maxRetries:5});
  });
  const run = (...args) => execFileSync(exe, args, options).trim();
  const functions = [normal,branch,{...branch,id:"unpinned",bindings:{}}];
  const config = {origin, project:"demo", compiler_dir, reference_file:"expected.bin", functions};
  const write = obj => writeFileSync(join(cwd,"config.json"),JSON.stringify(obj));
  write(config);
  const target = Buffer.from([0x8d,0x41,1,0xc3,0xe9,0xfb,0,0,0]);
  const ref = join(cwd,"expected.bin");
  writeFileSync(ref,target);
  const pin = run("pin","config.json");
  assert.match(pin,/^[a-f0-9]{64}$/);
  env.CALLSCOPE_VERIFIER_KEY = JSON.parse(cli("enable-verification","--pin",pin)).key;
  writeFileSync(ref, Buffer.alloc(9));
  assert.throws(()=>run("once","config.json",pin),/pin mismatch/);
  writeFileSync(ref,target);
  write({...config,functions:[{...normal,flags:["/link"]}]});
  assert.throws(()=>run("pin","config.json"),/invalid private/);
  write(config);
  assert.match(run("check","config.json",pin),/self-test passed/);
  assert.throws(()=>run("once","config.json",pin),/settings/);
  const policy = join(cwd,"config.json.settings.json");
  for (const scratch_volume of [null,"","invalid:", "X:/dir"]) {
    writeFileSync(policy,JSON.stringify({screening_off:true,scratch_volume}));
    for (const op of ["check","once"]) assert.throws(()=>run(op,"config.json",pin),/settings/);
    assert.equal(run("pin","config.json"),pin);
  }
  writeFileSync(policy,JSON.stringify({screening_off:true}));
  assert.equal(run("pin","config.json"),pin);
  assert.equal(run("once","config.json",pin),"idle");
  await api("import",admin,{functions:[...functions,{id:"unknown",bytes:4}].map(({id,bytes})=>({id,bytes}))});
  const log = [];
  async function submit(id,source) {
    const {token}=(await api("claim",worker,{id})).task;
    const claim = {id,token};
    const sub = await api("submit",worker,{...claim,reference:"private-report",source});
    assert.equal(sub.task.verification,"queued");
    return claim;
  }
  const first = await submit(normal.id,sibling+good.replace("a+1","a+2"));
  await api("accept",peer,first,409);
  child = spawn(exe, ["run","config.json",pin], {cwd, env, windowsHide:true,stdio:["ignore","pipe","pipe"]});
  for(const stream of [child.stdout, child.stderr]) stream.on("data", b=>log.push(b.toString()));
  let accepted = 0, revision;
  for (const [id,source,want] of [
    [normal.id,null,"mismatch"],
    [normal.id,"int f( {","compile_error"],
    [normal.id,good+" char big[5000000]={1};","unsupported"],
    [normal.id,good+" const char *clock=__TIME__;","unsupported"],
    [normal.id,"#include <vector>","unsupported"],
    ["unknown",good,"unsupported"],
    ["unpinned",tail,"unsupported"],
    [normal.id,sibling+good,"exact"],
    [branch.id,tail,"exact"],
  ]) {
    let claim;
    if (revision) {
      claim = revision;
      revision = null;
      assert.equal(claim.id,id);
      await api("submit",worker,{...claim,reference:"revised",source});
    } else claim = source===null ? first : await submit(id,source);
    const deadline=Date.now()+25000;
    let status;
    do {
      if (child.exitCode!==null) assert.fail("verifier stopped before completion");
      const state = (await api("board",worker)).tasks.find(row=>row.id===id);
      assert.equal(state.status,"submitted");
      status=state.verification;
      if (status!=="queued" && status!=="running") break;
      await wait(80);
    } while(Date.now()<deadline);
    assert.equal(status,want);
    const board=await api("board");
    assert.equal(board.counts.accepted,accepted);
    assert.equal(board.tasks,undefined);
    assert.ok(!JSON.stringify(board).includes("private-report"));
    if (want==="exact") {
      await api("accept",peer,claim);
      accepted++;
    } else {
      await api("accept",peer,claim,409);
      if (want==="mismatch" || want==="compile_error" || (want==="unsupported" && id===normal.id && !source.startsWith("#"))) {
        const {task} = await api("revise",worker,claim);
        assert.ok(task.token>claim.token);
        revision={id,token:task.token};
      } else await api("return",peer,{...claim,reason:"Please review the unsupported input."});
    }
  }
  assert.equal((await api("board")).counts.accepted,2);
  // Active roll-over fences the polling service and must make it stop.
  cli("disable-verification");
  if (child.exitCode===null) await once(child, "close", {signal:AbortSignal.timeout(12000)});
  assert.equal(child.exitCode,1);
  assert.deepEqual(log.join("").trim().split(/\r?\n/),[
    "mismatch","compile_error","unsupported","unsupported","unsupported","unsupported","unsupported","exact","exact",
    "callscope-verifier: verifier login refused"
  ]);
  assert.deepEqual(readdirSync(cwd).sort(),["config.json","config.json.running","config.json.settings.json","expected.bin"]);
});

test("drain binds a hold to the exact local approval and defers invalid screen output",
  {timeout:120000},async t=>{
    const {origin,cli,api,admin,worker}=await fixture(t);
    const cwd=mkdtempSync(join(tmpdir(),"screen demo "));
    t.after(()=>rmSync(cwd,{recursive:true,force:true,maxRetries:5}));
    const env={...process.env,TEMP:cwd,TMP:cwd};
    const call=(...args)=>execFileSync(exe,args,{cwd,env,encoding:"utf8",windowsHide:true,timeout:45000,stdio:"pipe"}).trim();
    const ids=["approved","flagged","wrong","blank","timeout","last"];
    const functions=ids.map(id=>({...normal,id}));
    writeFileSync(join(cwd,"expected"),Buffer.from([0x8d,0x41,1,0xc3]));
    writeFileSync(join(cwd,"local"),JSON.stringify({origin,project:"demo",compiler_dir,reference_file:"expected",functions}));
    const pin=call("pin","local");
    env.CALLSCOPE_VERIFIER_KEY=JSON.parse(cli("enable-verification","--pin",pin)).key;
    const screen=join(cwd,"stand-in.cjs");
    writeFileSync(screen,[
      'const fs=require("node:fs");',
      'if (process.env.CALLSCOPE_VERIFIER_KEY || fs.readdirSync(".").join()!=="candidate.cpp")process.exit(22);',
      'const src=fs.readFileSync(process.argv[2]);',
      'const hash=require("node:crypto").createHash("sha256").update(src).digest("hex");',
      'switch(src.toString().split("//")[1]){',
      'case "flagged":console.log("hold "+hash);break;',
      'case "wrong":console.log("pass "+"0".repeat(64));break;',
      'case "blank":break;',
      'case "timeout":setTimeout(()=>{},30000);break;',
      'default:console.log("pass "+hash);}'
    ].join("\n"));
    writeFileSync(join(cwd,"local.settings.json"),JSON.stringify({screen_command:[process.execPath,screen],
      screen_timeout_ms:3000,cpu_ms:16000,wall_ms:95000,memory_mib:550,scratch_mib:70,pause_programs:["example-paused.exe"]}));
    assert.equal(call("pin","local"),pin);
    await api("import",admin,{functions:ids.map(id=>({id,bytes:4}))});
    const rows=[];
    for(const id of ids) {
      const {token}=(await api("claim",worker,{id})).task;
      const source=good+"//"+id;
      await api("submit",worker,{id,token,source,reference:"test"});
      rows.push({id,token,hash:require("node:crypto").createHash("sha256").update(source).digest("hex")});
    }
    assert.throws(()=>call("drain","local",pin),/three consecutive screening errors/);
    const states=async()=>Object.fromEntries((await api("board",worker)).tasks.map(r=>[r.id,r.verification]));
    assert.deepEqual(await states(),{approved:"exact",flagged:"held",wrong:"queued",blank:"queued",timeout:"queued",last:"queued"});
    call("release","local",pin,String(rows[1].token),rows[1].hash);
    assert.equal(call("once","local",pin),"exact");
    assert.equal((await states()).flagged,"exact");
    writeFileSync(join(cwd,"local.settings.json"),JSON.stringify({screening_off:true}));
    assert.equal(call("pin","local"),pin);
    assert.match(call("drain","local",pin),/counts \{"exact":4\}/);
  });

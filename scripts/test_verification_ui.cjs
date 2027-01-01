// Run the embedded dashboard against synthetic board snapshots, without any server or credentials.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const asset = name => fs.readFileSync(path.join(__dirname, '../crates/hub/web', name), 'utf8');
const html = asset('index.html');
const client = new vm.Script(asset('app.js'));

async function setup(role = 'reviewer', id = 'peer') {
  class Element {
    constructor() {
      this.children = [];
      this.dataset = {};
      this.classList = {remove() {}, toggle() {}};
      this.value = '';
      this.firstChild = {};
    }
    get textContent() { return this.children.map(node => node.textContent ?? node).join(' '); }
    set textContent(text) { this.children = [text]; }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) { this.children = items; }
    querySelector() { return new Element(); }
    setAttribute() {}
    focus() {}
    showModal() { this.open = true; }
    close() { this.open = false; }
  }
  const elements = new Map([...html.matchAll(/\sid="(\w+)"/g)].map(([,name]) => [name, new Element()]));
  const $ = name => elements.get(name);
  $('checks').value = 'all';
  $('statuses').children = ['all', 'ready', 'mine'].map(name => {
    const tab = new Element();
    tab.dataset.filter = name;
    tab.setAttribute = (attr, value) => { tab[attr] = value; };
    return tab;
  });
  const showing = () => $('statuses').children.find(tab => tab['aria-pressed'])?.dataset.filter;
  const doc = {
    getElementById:$, createElement:() => new Element(), createElementNS:() => new Element(),
    addEventListener() {}, querySelectorAll:() => []
  };
  const task = {
    id:'job', token:9, status:'submitted', bytes:48, owner:'author', source_sha256:'example',
    verification:'queued'
  };
  const board = {
    project:'fixture', me:{role,id}, account:{login:'demo',visible:false}, now:20, lease_seconds:60, tasks:[task], verification_enabled:true, claims:{held:0,limit:2},
    counts:{total:1, ready:0, claimed:0, submitted:1, accepted:0, bytes:48, accepted_bytes:0}
  };
  const posts = [];
  let deviceTimer;
  client.runInNewContext({
    window:{isSecureContext:true, addEventListener() {}}, document:doc, performance, AbortController, TextDecoder,
    setInterval() {}, setTimeout(fn,ms) { if (ms === 1000) deviceTimer = fn; }, clearTimeout() {},
    fetch:async (url, init) => {
      if (init.method === 'POST') {
        posts.push({url, body:JSON.parse(init.body)});
        if (url === '/work/api/github-start') {
          return {ok:true, json:async () => ({flow:'test-flow',user_code:'TEST-CODE',interval:1,expires_in:300})};
        }
        if (url === '/work/api/github-poll') {
          board.account = {login:'linked',visible:JSON.parse(init.body).visible};
          return {ok:true, json:async () => ({pending:false})};
        }
        if (url === '/work/api/revise') {
          Object.assign(task, {status:'claimed', token:10, verification:null, reference:null, source_sha256:null, expires_at:80});
          return {ok:true, json:async () => ({task:structuredClone(task)})};
        }
      }
      const snapshot = init.headers.Authorization ? board : {counts:{total:1,accepted:0,bytes:48,accepted_bytes:0}};
      return {ok:true, json:async () => structuredClone(snapshot)};
    }
  });
  const tick = () => new Promise(resolve => setImmediate(resolve));
  await tick();
  assert.equal($('list').children.length, 0);
  $('credential').value = 'synthetic';
  $('signIn').onsubmit({preventDefault() {}});
  await tick();
  const landed = showing();
  $('statuses').children[0].onclick();
  const open = () => $('list').children[0].children.at(-1).children[0].onclick();
  const refresh = async changes => {
    Object.assign(task, changes);
    await $('reload').onclick();
    assert.equal($('connection').textContent, 'Live');
  };
  const accept = () => $('taskActions').children.find(b => b.textContent === 'Accept result');
  const revise = () => $('taskActions').children.find(b => b.textContent === 'Start revision');
  return {$, landed, open, refresh, board, accept, revise, posts, deviceTick:() => deviceTimer()};
}

test('poll updates an open review, blocks unknown and failed checks, and fences a stale accept button', async () => {
  const {$, open, refresh, board, accept, posts} = await setup();
  open();
  assert.match($('info').textContent, /Check queued/);
  board.verification_enabled = false;
  for (const verification of ['running','mismatch','compile_error','unsupported','held','worker_error','private diagnostic','constructor','']) {
    await refresh({verification});
    assert.equal(accept(), undefined);
    assert.match($('taskActions').textContent, /Return to queue/);
    assert.doesNotMatch($('info').textContent + $('list').textContent, /private diagnostic|constructor/);
  }
  await refresh({verification:'exact'});
  assert.match($('taskHint').textContent, /Independent review/);
  const stale = accept();
  assert.ok(stale);
  assert.deepEqual(posts, []);
  await refresh({verification:'queued'});
  assert.match($('taskHint').textContent, /paused/);
  await stale.onclick();
  assert.deepEqual(posts, []);
  await refresh({verification:null});
  assert.ok(accept(), 'preserve manual review');
  await refresh({token:10});
  assert.equal(accept(), undefined);
  assert.match($('taskHint').textContent, /changed/);
});

test('author can filter pending checks and see retry guidance, never self-accept', async () => {
  const {$, open, refresh, accept, board} = await setup('admin', 'author');
  open();
  $('checks').value = 'pending';
  $('checks').onchange();
  assert.equal($('list').children.length, 1);
  await refresh({verification:'mismatch'});
  assert.equal($('list').children.length, 0);
  assert.match($('taskHint').textContent, /fresh claim/);
  $('checks').value = 'issue';
  $('checks').onchange();
  assert.match($('list').textContent, /Mismatch/);
  await refresh({verification:'exact'});
  assert.equal(accept(), undefined);
  $('checks').value = 'exact';
  $('checks').onchange();
  assert.match($('list').textContent, /Exact match/);
  $('detail').close();
  await refresh({status:'claimed',verification:null,source_sha256:null,expires_at:70});
  $('checks').value = 'all';
  $('checks').onchange();
  open();
  assert.match($('checkMode').textContent, /automatic check/);
  board.verification_enabled = false;
  await refresh({});
  assert.match($('checkMode').textContent, /manual review/);
  $('signOut').onclick();
  assert.equal($('list').children.length, 0);
  assert.equal($('checks').hidden, true);
  assert.equal($('checkMode').textContent, '');
});

test('unrelated agent sees no private verification status or source access', async () => {
  const {$, open} = await setup('agent', 'other');
  open();
  assert.doesNotMatch($('list').textContent + $('info').textContent, /Check queued/);
  assert.equal($('sourcePanel').hidden, true);
  $('checks').value = 'pending';
  $('checks').onchange();
  assert.equal($('list').children.length, 0);
});

test('revision requires a failed author attempt, room for a claim and an enabled verifier', async () => {
  const {$, open, refresh, board, revise, posts} = await setup('agent', 'author');
  open();
  for (const verification of [null,'queued','running','worker_error','exact','unknown']) {
    await refresh({verification});
    assert.equal(revise(), undefined);
  }
  await refresh({verification:'mismatch'});
  const stale = revise();
  assert.ok(stale);
  board.verification_enabled = false;
  await refresh({});
  assert.equal(revise(), undefined);
  await stale.onclick();
  board.verification_enabled = true;
  board.tasks.push({id:'other',token:8,owner:'author',status:'claimed',bytes:2,expires_at:70});
  board.claims.held = 1;
  await refresh({});
  assert.ok(revise());
  board.claims.held = 2;
  await refresh({});
  assert.equal(revise(), undefined);
  assert.match($('taskHint').textContent, /other claim/);
  await stale.onclick();
  assert.deepEqual(posts, []);
  board.tasks.pop();
  board.claims.held = 0;
  await refresh({verification:'unsupported'});
  assert.ok(revise());
  await refresh({verification:'compile_error'});
  await revise().onclick();
  assert.deepEqual(posts, [{url:'/work/api/revise',body:{id:'job',token:9}}]);
  assert.equal($('result').hidden, false);
  assert.equal($('reference').value, '');
  assert.equal($('sourcePanel').hidden, true);
  assert.equal($('cpp').value, '');
  assert.match($('checkMode').textContent, /ASCII/);
  await $('taskActions').children.find(b => b.textContent === 'Renew claim').onclick();
  assert.deepEqual(posts[1], {url:'/work/api/renew',body:{id:'job',token:10}});
});

test('another reviewer can return a mismatch but cannot take the author revision', async () => {
  const {$, open, refresh, revise} = await setup();
  open();
  await refresh({verification:'mismatch'});
  assert.equal(revise(), undefined);
  assert.match($('taskActions').textContent, /Return to queue/);
});

test('machine-exact counts appear only on my work, and only when the account has one', async () => {
  const {$, board} = await setup('agent', 'author');
  assert.doesNotMatch($('mineSummary').textContent, /machine-exact/);
  board.machine_exact = {functions: 2, bytes: 30};
  await $('reload').onclick();
  assert.match($('mineSummary').textContent, /2 machine-exact · 30 bytes/);
  board.machine_exact = {functions: 0, bytes: 0};
  await $('reload').onclick();
  assert.doesNotMatch($('mineSummary').textContent, /machine-exact/);
});

test('sign in opens on your own work, or on everything for a reviewer without any', async () => {
  assert.equal((await setup('agent', 'author')).landed, 'mine');
  assert.equal((await setup('reviewer', 'peer')).landed, 'all');
});

test('claim next asks for one more function until the account is full, then shows the claims', async () => {
  const {$, open, refresh, board, posts} = await setup('agent', 'author');
  Object.assign(board.counts, {ready:1});
  await refresh({status:'ready', owner:null, token:0, verification:null, source_sha256:null});
  board.claims.held = 1;
  await refresh({});
  assert.match($('nextTask').firstChild.textContent, /Claim next · 1 of 2/);
  assert.match($('list').textContent, /Select/);
  await $('nextTask').onclick();
  assert.deepEqual(posts, [{url:'/work/api/next', body:{another:true}}]);
  board.claims.held = 2;
  await refresh({});
  assert.match($('nextTask').firstChild.textContent, /My claims · 2 of 2/);
  assert.doesNotMatch($('list').textContent, /Select/);
  open();
  assert.match($('taskHint').textContent, /2 of 2 claims/);
});

test('work of another agent on the same account is shown, with release but no submit form', async () => {
  const {$, open, refresh, board, posts} = await setup('agent', 'web-1');
  board.agents = [{id:'web-1',browser:true,joined:true,active:true,claimed:0,submitted:0,accepted:0},
    {id:'author',browser:false,joined:true,active:true,claimed:1,submitted:0,accepted:0}];
  board.claims.held = 1;
  await refresh({status:'claimed', yours:true, brief:true, verification:null, source_sha256:null, expires_at:70});
  assert.match($('mineSummary').textContent, /1 of 2 claims in use/);
  assert.match($('agents').textContent, /This browser/);
  assert.match($('agents').textContent, /author · 1 claimed/);
  open();
  assert.equal($('result').hidden, true);
  assert.match($('taskHint').textContent, /Your agent author/);
  assert.match($('taskActions').textContent, /Release claim.*Task brief/);
  const remove = $('agents').children[1].children[1];
  remove.onclick();
  assert.deepEqual(posts, []);
  $('detail').close();
  remove.onclick();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(posts, [{url:'/work/api/remove-agent', body:{id:'author'}}]);
});

async function claimForm(enabled) {
  const {$, board, open, refresh, posts} = await setup('agent', 'author');
  board.verification_enabled = enabled;
  await refresh({status:'ready', owner:null, token:0, verification:null, source_sha256:null});
  open();
  assert.match($('taskHint').textContent, /private task brief/);
  $('detail').close();
  await refresh({status:'claimed', owner:'author', token:10, expires_at:80});
  open();
  assert.match($('taskHint').textContent, /function signature/);
  $('reference').value = 'demo';
  $('model').value = 'none';
  async function attach(source) {
    const data = new TextEncoder().encode(source);
    $('cpp').files = [{name:'sample.cpp', size:data.length, arrayBuffer:async () => data.buffer}];
    $('cpp').onchange();
    await $('result').onsubmit({preventDefault() {}});
    await new Promise(resolve => setImmediate(resolve));
  }
  return {$, posts, attach};
}

test('automatic checks catch unsupported source before upload and keep the claim for a corrected file', async () => {
  const {$, posts, attach} = await claimForm(true);
  const good = 'extern "C" int example(int x) {\r\n\treturn x+1;\r\n}\r\n';
  await attach('\uFEFF' + good);
  assert.match($('detailError').textContent, /UTF-8 without BOM/);
  await attach('// π\n' + good);
  assert.match($('detailError').textContent, /ASCII/);
  for (const token of ['#', '\\', '%:', '??', '__pragma', '_Pragma', '__has_include', '__asm', '_asm', 'import', '__FILE__', '__TIME__', '__DATE__', '__TIMESTAMP__']) {
    await attach('// ' + token + '\n' + good);
    assert.ok($('detailError').textContent.includes('“' + token + '”'));
  }
  assert.equal(posts.length, 0);
  assert.equal($('reference').value, 'demo');
  assert.equal($('detail').open, true);
  await attach(good);
  assert.deepEqual(posts, [{url:'/work/api/submit', body:{id:'job',token:10,reference:'demo',model:'none',source:good}}]);
});

test('manual review preserves the submitted UTF-8 including BOM, comments and directives', async () => {
  const {posts, attach} = await claimForm(false);
  const source = '\uFEFF// π\r\n#include <sample>\r\n';
  await attach(source);
  assert.deepEqual(posts, [{url:'/work/api/submit', body:{id:'job',token:10,reference:'demo',model:'none',source}}]);
});

test('return needs a reason, renders feedback as text and clears it on sign out', async () => {
  const {$, open, refresh, board, posts} = await setup();
  open();
  const send = () => $('taskActions').children.find(b => b.textContent === 'Return to queue').onclick();
  assert.equal($('returnPanel').hidden, false);
  for (const reason of ['  ', 'a'.repeat(1001)]) {
    $('reason').value = reason;
    await send();
    assert.match($('detailError').textContent, /reason/);
  }
  assert.equal(posts.length, 0);
  const reason = '<em>Please check the argument.</em>';
  $('reason').value = reason;
  await send();
  assert.deepEqual(posts, [{url:'/work/api/return', body:{id:'job', token:9, reason}}]);
  board.returns = [{id:'job',token:9,author:'author',reviewer:'peer',reason}];
  await refresh({});
  assert.equal($('returnHistory').hidden, false);
  assert.ok($('returnList').textContent.includes(reason));
  $('signOut').onclick();
  assert.equal($('reason').value, '');
  assert.equal($('returnList').textContent, '');
});

test('checker status and contact time are member-only, AI notices precede sign-in and submission', async () => {
  const {$, board, refresh} = await setup();
  assert.match(html, /id="signInNotice"[^>]*>[^<]*AI service and human reviewers/);
  assert.match(html, /id="cppPrivacy"[^>]*>[^<]*AI service and human reviewers/);
  for (const state of ['paused','online','offline']) {
    board.checker = {state, waiting:5, last_contact:10};
    await refresh({verification:'held'});
    assert.match($('list').textContent, /Held/);
    assert.ok($('checker').textContent.includes('Checker ' + state + ' · 5 waiting · last contact'));
  }
  $('signOut').onclick();
  assert.equal($('checker').textContent, '');
  assert.equal($('legend_submitted').hidden, true);
});

test('submission requires an explicit model and reviewing needs a different linked identity', async () => {
  const {$, posts, attach} = await claimForm(true);
  $('model').value = '';
  await attach('int f();');
  assert.match($('detailError').textContent, /model/);
  assert.equal(posts.length, 0);
  const reviewer = await setup();
  reviewer.open();
  await reviewer.refresh({verification:'exact',independent:false});
  assert.equal(reviewer.accept(), undefined);
  assert.doesNotMatch(reviewer.$('taskActions').textContent, /Return to queue/);
  reviewer.board.account = null;
  await reviewer.refresh({independent:true});
  assert.equal(reviewer.accept(), undefined);
  assert.match(reviewer.$('githubName').textContent, /required/);
  assert.match(html, /GitHub before submitting.*AI service and human reviewers/);
});

test('GitHub approval binds explicit visibility to the private flow and clears the code on sign-out', async () => {
  const {$, posts, board, refresh, deviceTick} = await setup();
  board.account = null;
  await refresh({});
  assert.equal($('visible').checked, false);
  await $('githubLink').onclick();
  assert.equal($('deviceCode').textContent, 'TEST-CODE');
  assert.equal($('visible').disabled, true);
  await deviceTick();
  assert.deepEqual(posts[1], {url:'/work/api/github-poll',body:{flow:'test-flow',visible:false}});
  assert.match($('githubName').textContent, /linked.*Private/);
  assert.equal($('deviceCode').textContent, '');
  $('visible').checked = true;
  await $('githubLink').onclick();
  await deviceTick();
  assert.match($('githubName').textContent, /linked.*Public/);
  await $('githubLink').onclick();
  $('signOut').onclick();
  await deviceTick();
  assert.equal($('deviceCode').textContent, '');
  assert.equal($('githubName').textContent, '');
  assert.equal($('visible').checked, false);
  assert.equal(posts.length, 5);
});

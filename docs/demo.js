'use strict';
// The answers live in game.js. Everything here only shows them.
const all = selector => [...document.querySelectorAll(selector)];
const byId = id => document.getElementById(id);
const el = (tag, text = '', className = '') => Object.assign(document.createElement(tag), { textContent: text, className });
const press = (selector, key, value) => {
  for (const b of all(selector)) b.setAttribute('aria-pressed', b.dataset[key] === value);
};

const games = GAME.functions;
const find = rva => games.find(f => f.rva === rva);
const named = name => games.find(f => f.views[0].name === name);
let selected = named('hurt_player');
let target = named('add_item');
let mode = 'calls';
let bare = false;
const data = f => f.views[bare ? 1 : 0];
const label = f => data(f).name;

function pick(f, text = label(f)) {
  const b = el('button', text, 'pick');
  b.type = 'button';
  b.addEventListener('click', () => { selected = f; show(); byId('selected').focus({ preventScroll: true }); reveal(); });
  return b;
}
// On a small screen the answer sits below the list: bring it into view.
function reveal() {
  const top = byId('selected').getBoundingClientRect().top;
  if (top < 0 || top > innerHeight * 0.6) byId('selected').scrollIntoView({ block: 'start' });
}
function code(text) {
  const box = el('pre', '', 'snippet');
  box.tabIndex = 0;
  const names = new Map(games.map(f => [label(f), f]));
  for (const line of text.split('\n')) {
    const row = el('span', '', 'line');
    for (const part of line.split(/("[^"]*"|\b\w+\b)/)) {
      const kind = part[0] === '"' ? 'str' : names.has(part) ? 'fn' : /^(0x[\da-f]+|\d+)$/i.test(part) ? 'num'
        : /^(int|int4|void|unsigned|return|if|else|for|while|do|const|volatile|sub|add|call|mov|movsxd|lea|ret|xor|cmp|test|push|pop|imul|inc|dec|jmp|j[a-z]{1,2})$/.test(part) ? 'kw' : '';
      row.append(kind ? el('span', part, kind) : part);
    }
    box.append(row, '\n');
  }
  return box;
}
const list = (title, rvas, none) => {
  const box = el('div', '', 'side');
  box.append(el('h4', title), ...(rvas.length ? rvas.map(r => pick(find(r))) : [el('p', none, 'note')]));
  return box;
};
const planned = part => 'Made with: callscope dump game.dll ' + label(selected) + ' --mode ' + part + '. Assembly and C are not in the v0.1.10 download. They are planned for the next release.';
const HOOK = { Safe: 'Yes', Caution: 'Yes, with care', Unsafe: 'No' };
const WAYS = { CallsitePatch: 'Change the places that call it', InlineDetour5B: 'Jump away at its start, short jump', InlineDetour14B: 'Jump away at its start, long jump' };

const views = {
  calls() {
    const map = el('div', '', 'map');
    map.append(list('Called by', selected.callers, 'No callers found in this file.'), el('div', label(selected), 'here'), list('Calls', selected.callees, 'It calls nothing.'));
    return [map, el('p', 'Click a function to follow the call.', 'note')];
  },
  path() {
    const row = el('label', 'From ' + label(selected) + ' to ', 'route'), choice = el('select');
    choice.id = 'target';
    for (const f of games) if (f !== selected) choice.append(Object.assign(el('option', label(f)), { value: f.rva }));
    if (target === selected) target = games.find(f => f !== selected);
    choice.value = target.rva;
    choice.addEventListener('change', () => { target = find(choice.value); show(); byId('target').focus(); });
    row.append(choice);
    const steps = selected.paths[target.rva], chain = el('ol', '', 'chain');
    if (!steps) return [row, el('p', 'No route found. ' + label(selected) + ' does not lead to ' + label(target) + '.')];
    for (const r of steps) { const li = el('li'); li.append(pick(find(r))); chain.append(li); }
    return [row, chain, el('p', 'The shortest route, ' + (steps.length - 1) + (steps.length === 2 ? ' call' : ' calls') + ' long.', 'note')];
  },
  texts() {
    if (!selected.texts.length) return [el('p', 'This function uses no texts.')];
    const ul = el('ul', '', 'texts');
    for (const t of selected.texts) ul.append(el('li', '“' + t + '”'));
    return [ul, el('p', 'Texts are often the fastest way to find a function in a big program.', 'note')];
  },
  asm: () => [code(data(selected).asm), el('p', planned('asm'), 'note')],
  c: () => [code(data(selected).c), el('p', 'A readable guess, made without our source. ' + planned('c'), 'note')],
  source() {
    return [code(selected.source), el('p', 'What we really wrote. With a real game you never get to see this. Compare it with the C tab.', 'note')];
  },
  hook() {
    const [verdict, best, ways] = selected.hook;
    const dl = el('dl', '', 'ways');
    for (const [kind, v] of ways) { const d = el('div'); d.append(el('dt', WAYS[kind] || kind), el('dd', HOOK[v] || v, v.toLowerCase())); dl.append(d); }
    return [el('p', HOOK[verdict] + '. Best way: ' + (WAYS[best] || best).toLowerCase() + '.', 'verdict ' + verdict.toLowerCase()), dl,
      el('p', 'Hooking means running your own code when the game calls this function. That is how many plugins work.', 'note')];
  },
  update() {
    const [place, changed, size] = selected.update, moved = place !== selected.rva;
    const gone = games.filter(f => !f.update[0]), edited = games.filter(f => f.update[1]);
    const [state, text] = !place ? ['unsafe', 'Not found in the new version. A plugin that uses it needs another way in.']
      : changed ? ['caution', 'Found again at ' + place + ', but its code changed (' + selected.size + ' bytes, now ' + size + '). Check it before you rely on it.']
      : moved ? ['safe', 'Same code, new place: ' + selected.rva + ' became ' + place + '.'] : ['safe', 'Same code, same place.'];
    const sum = el('div', '', 'side');
    sum.append(el('h4', 'Look at these first'), ...gone.concat(edited).map(f => pick(f, label(f) + (f.update[0] ? ': code changed' : ': not found'))));
    return [el('p', text, 'verdict ' + state), sum, el('p', 'We changed the game and built it again. CallScope found ' + (games.length - gone.length) + ' of ' + games.length + ' functions again.', 'note')];
  }
};
function raw() {
  const r = data(selected).raw;
  if (mode === 'update') return [GAME.update[bare ? 1 : 0]];
  if (mode === 'path') return r.path[target.rva] ? [['path game.dll ' + label(selected) + ' ' + label(target), r.path[target.rva]]] : [];
  return r[mode] || [];
}
function showList() {
  const q = byId('find').value.trim().toLowerCase();
  const rows = games.map(f => [f, q ? f.texts.find(t => t.toLowerCase().includes(q)) : '']).filter(([f, t]) => !q || t || label(f).toLowerCase().includes(q));
  byId('functions').replaceChildren(...rows.map(([f, t]) => {
    const b = pick(f);
    b.dataset.fn = f.rva;
    b.setAttribute('aria-pressed', f === selected);
    if (t) b.append(el('small', '“' + t + '”'));
    return b;
  }));
  byId('count').textContent = rows.length ? rows.length + ' of ' + games.length + ' functions' : 'Nothing found. Try “door”, “save” or “hunger”.';
}
function show() {
  if (bare && mode === 'source') mode = 'c';
  byId('bare').checked = bare;
  for (const b of all('[data-fn]')) b.setAttribute('aria-pressed', b.dataset.fn === selected.rva);
  press('[data-mode]', 'mode', mode);
  document.querySelector('[data-mode=source]').hidden = bare;
  byId('selected').textContent = label(selected);
  byId('place').textContent = 'at ' + selected.rva + ', ' + selected.size + ' bytes';
  byId('what').textContent = bare ? 'No name, so CallScope makes one from its place. Its texts and calls are your clues.' : selected.about;
  byId('answer').replaceChildren(...views[mode]());
  const lines = raw();
  byId('rawbox').hidden = !lines.length;
  byId('raw').textContent = lines.map(([cmd, out]) => '> callscope ' + cmd + '\n' + out).join('\n\n');
}
const tasks = {
  key: ['key', false, 'open_door', 'texts'],
  hurt: ['', false, 'hurt_player', 'calls'],
  loot: ['', false, 'game_tick', 'path', 'add_item'],
  update: ['', false, 'weapon_power', 'update'],
  bare: ['starving', true, 'update_hunger', 'calls']
};
for (const b of all('[data-task]')) b.addEventListener('click', () => {
  const [query, hide, name, view, to] = tasks[b.dataset.task];
  byId('find').value = query;
  bare = hide; selected = named(name); mode = view;
  if (to) target = named(to);
  showList(); show(); reveal();
});
for (const b of all('[data-mode]')) b.addEventListener('click', () => { mode = b.dataset.mode; show(); });
byId('find').addEventListener('input', showList);
byId('bare').addEventListener('change', e => { bare = e.target.checked; showList(); show(); });
byId('selected').tabIndex = -1;
showList(); show();
byId('lab').hidden = false;
document.querySelector('.tasks').hidden = false;

// Commands: the visitor's own names, quoted for their shell. Nothing leaves the page.
let os = 'windows';
function quote(value) {
  if (/^[\w.:\\/][\w.:\\/-]*$/.test(value) && !(os === 'linux' && value.includes('\\'))) return value;
  return os === 'windows' ? "'" + value.replace(/'/g, "''") + "'" : "'" + value.replace(/'/g, "'\\''") + "'";
}
function showCommands() {
  press('[data-os]', 'os', os);
  for (const s of all('[data-for]')) s.hidden = s.dataset.for !== os;
  const names = { file: byId('file').value.trim() || 'demo.dll', func: byId('func').value.trim() || 'entry_alpha' };
  for (const c of all('[data-cmd]')) {
    c.textContent = (os === 'windows' ? '.\\callscope.exe ' : './callscope ')
      + c.dataset.cmd.replace(/\{(\w+)\}/g, (_, key) => quote(names[key]));
  }
  byId('feedback').textContent = '';
}
for (const b of all('[data-os]')) b.addEventListener('click', () => { os = b.dataset.os; showCommands(); });
for (const id of ['file', 'func']) byId(id).addEventListener('input', showCommands);
if (/Linux/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent)) os = 'linux';
showCommands();

for (const b of all('.copy')) {
  const code = b.parentElement.querySelector('code');
  b.setAttribute('aria-label', 'Copy: ' + b.parentElement.querySelector('p').textContent);
  b.hidden = !navigator.clipboard?.writeText;
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      byId('feedback').textContent = 'Copied: ' + code.textContent;
    } catch {
      byId('feedback').textContent = 'Could not copy. Select the command and copy it by hand.';
    }
  });
}

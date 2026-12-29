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
let target = named('show_message');
let routeIndex = 0;
let mode = 'calls';
let bare = false;
const data = f => f.views[bare ? 1 : 0];
const label = f => data(f).name;

function setStart(f) {
  if (f === target) target = selected;
  selected = f;
  routeIndex = 0;
  show();
}
function pick(f, text = label(f)) {
  const b = el('button', text, 'pick');
  b.type = 'button';
  b.addEventListener('click', () => { setStart(f); byId('selected').focus({ preventScroll: true }); reveal(); });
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

// Keep CallScope's saved answer first. Each alternative must follow a real
// call and reduce the recorded distance to the target by exactly one hop.
function shortestRoutes(from, to) {
  const saved = from.paths[to.rva];
  if (!saved) return [];
  const routes = [saved];
  function visit(f, path) {
    if (f === to) {
      if (path.some((r, i) => r !== saved[i])) routes.push(path);
      return;
    }
    for (const r of f.callees) {
      const next = find(r);
      const remaining = next === to ? 1 : next.paths[to.rva]?.length;
      if (path.length + remaining === saved.length) visit(next, [...path, r]);
    }
  }
  visit(from, [from.rva]);
  return routes;
}

// Wide and narrow coordinates for the fixed example. Only positions are
// editorial. The functions, arrows, labels and routes all come from game.js.
const positions = {
  next_random:   [ 91,  44, 262,  38],
  roll_damage:   [288,  44,  98, 112],
  weapon_power:  [502,  44,  98,  38],
  attack_enemy:  [288, 133,  98, 188],
  drop_loot:     [502, 133, 262, 112],
  add_item:      [708, 133, 262, 188],
  game_tick:     [ 91, 222,  98, 275],
  hurt_player:   [451, 222,  98, 432],
  show_message:  [708, 222, 262, 352],
  update_hunger: [260, 300,  98, 352],
  armor_reduce:  [451, 300, 262, 455],
  save_game:     [ 91, 376,  98, 522],
  load_game:     [395, 398, 262, 552],
  save_checksum: [247, 455,  98, 602],
  open_door:     [708, 364, 262, 682],
  has_item:      [708, 455,  98, 682]
};
// Guide longer edges through the gaps between labels.
const bends = [{
  'drop_loot next_random': [[439, 86], [162, 86]],
  'attack_enemy show_message': [[398, 176], [535, 184]],
  'update_hunger show_message': [[331, 264], [573, 264]],
  'save_game show_message': [[296, 361], [514, 373]],
  'load_game show_message': [[582, 399], [638, 341]]
}, {
  'game_tick next_random': [[197, 238], [163, 70]],
  'game_tick hurt_player': [[187, 308], [187, 402]],
  'game_tick save_game': [[0, 312], [0, 477]],
  'attack_enemy show_message': [[177, 245]],
  'drop_loot show_message': [[354, 145], [354, 284]],
  'load_game show_message': [[350, 516], [350, 400]],
  'save_game show_message': [[181, 481], [181, 415]],
  'open_door show_message': [[354, 628], [354, 381]]
}];
const svg = (name, attrs) => {
  const node = document.createElementNS('http://www.w3.org/2000/svg', name);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
};

function callWeb(steps) {
  const compact = byId('answer').clientWidth < 620;
  const graph = svg('svg', { viewBox: compact ? '0 0 360 720' : '0 0 800 500',
    class: compact ? 'call-web compact' : 'call-web', role: 'group', 'aria-label': 'Call graph. Choose a destination.' });
  const point = f => positions[f.views[0].name].slice(compact ? 2 : 0, compact ? 4 : 2);
  const hw = compact ? 68 : 71, hh = 19;
  function port([x, y], [a, b], gap) {
    const dx = a - x, dy = b - y;
    const scale = 1 / Math.max(Math.abs(dx) / hw, Math.abs(dy) / hh) + gap / Math.hypot(dx, dy);
    return [x + scale * dx, y + scale * dy];
  }
  const defs = svg('defs', {});
  for (const kind of ['other', 'route']) {
    const arrow = svg('marker', { id: 'tip-' + kind, markerUnits: 'userSpaceOnUse', markerWidth: 9,
      markerHeight: 10, refX: 9, refY: 5, orient: 'auto' });
    arrow.append(svg('path', { d: 'M0 0L9 5L0 10Z', class: 'tip-' + kind }));
    defs.append(arrow);
  }
  graph.append(defs);
  const lit = [];
  for (const f of games) {
    for (const r of f.callees) {
      const next = find(r), a = point(f), b = point(next);
      const via = bends[+compact][f.views[0].name + ' ' + next.views[0].name] || [];
      const start = port(a, via[0] || b, 1), end = port(b, via.at(-1) || a, 3);
      const curve = via.length === 2 ? ' C' + via.join(' ') : via.length ? ' Q' + via[0] : ' L';
      const i = steps.indexOf(f.rva), on = i >= 0 && steps[i + 1] === r;
      const edge = svg('path', { d: 'M' + start + curve + ' ' + end,
        class: on ? 'edge on' : 'edge', 'data-from': f.rva, 'data-to': r,
        'marker-end': on ? 'url(#tip-route)' : 'url(#tip-other)' });
      if (on) lit.push(edge);
      else graph.append(edge);
    }
  }
  graph.append(...lit);
  for (const f of games) {
    const [x, y] = point(f);
    const kind = f === selected ? 'start' : f === target ? 'end' : steps.includes(f.rva) ? 'via' : '';
    const node = svg('g', { transform: 'translate(' + x + ' ' + y + ')', 'data-id': f.rva, class: 'vertex ' + kind,
      role: 'button', tabindex: f === selected ? -1 : 0, 'aria-disabled': f === selected,
      'aria-label': (f === selected ? 'Start ' : f === target ? 'Destination ' : 'Route to ') + label(f) });
    node.setAttribute('aria-pressed', f === target);
    const text = svg('text', { 'text-anchor': 'middle', y: 5 });
    text.textContent = label(f);
    node.append(svg('rect', { x: -hw, y: -hh, width: hw * 2, height: hh * 2, rx: 8 }), text);
    const choose = () => {
      if (f === selected || f === target) return;
      target = f; routeIndex = 0; show();
      byId('answer').querySelector('.vertex.end').focus({ preventScroll: true });
    };
    node.addEventListener('click', choose);
    node.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(); }
    });
    graph.append(node);
  }
  return graph;
}

const views = {
  calls() {
    const map = el('div', '', 'map');
    map.append(list('Called by', selected.callers, 'No callers found in this file.'), el('div', label(selected), 'here'), list('Calls', selected.callees, 'It calls nothing.'));
    return [map, el('p', 'Click a function to follow the call.', 'note')];
  },
  path() {
    if (target === selected) target = find(selected.callees[0]) || games.find(f => f !== selected);
    const row = el('div', '', 'route');
    function endpoint(title, id, value) {
      const box = el('label', title), choice = el('select');
      choice.id = id;
      for (const f of games) if (id !== 'target' || f !== selected)
        choice.append(Object.assign(el('option', label(f)), { value: f.rva }));
      choice.value = value.rva;
      choice.addEventListener('change', () => {
        if (id === 'target') { target = find(choice.value); routeIndex = 0; show(); }
        else setStart(find(choice.value));
        byId(id).focus({ preventScroll: true });
      });
      box.append(choice);
      return box;
    }
    const swap = el('button', '⇄', 'swap');
    swap.type = 'button'; swap.title = 'Swap start and destination';
    swap.setAttribute('aria-label', swap.title);
    swap.addEventListener('click', () => {
      setStart(target);
      byId('answer').querySelector('.swap').focus({ preventScroll: true });
    });
    row.append(endpoint('From', 'origin', selected), swap, endpoint('To', 'target', target));
    const routes = shortestRoutes(selected, target);
    const steps = routes[routeIndex] || [];
    const summary = el('div', '', 'route-summary'), chain = el('ol', '', 'chain');
    if (steps.length) {
      const n = steps.length - 1;
      summary.append(el('b', (routes.length > 1 ? 'Route ' + (routeIndex + 1) + ' of ' + routes.length : 'Shortest route')
        + ' · ' + n + (n === 1 ? ' call' : ' calls') + ' long'));
      if (routes.length > 1) {
        const next = el('button', 'Next route →', 'next-route');
        next.type = 'button';
        next.addEventListener('click', () => {
          routeIndex = (routeIndex + 1) % routes.length; show();
          byId('answer').querySelector('.next-route').focus({ preventScroll: true });
        });
        summary.append(next);
      }
      for (const r of steps) {
        const li = el('li'), step = pick(find(r));
        step.title = 'Start at ' + label(find(r));
        step.setAttribute('aria-label', step.title);
        li.append(step);
        chain.append(li);
      }
    } else {
      summary.append(el('b', 'No route found'), el('span', target.paths[selected.rva]
        ? 'Try swapping the direction.' : 'No recorded calls connect these functions in this direction.'));
    }
    const panel = el('div', '', 'web-panel');
    panel.append(callWeb(steps));
    byId('route-status').textContent = steps.length
      ? summary.firstChild.textContent + '. ' + steps.map(r => label(find(r))).join(' calls ')
      : 'No route found from ' + label(selected) + ' to ' + label(target) + '.';
    const hint = el('p', 'Arrows point from caller to callee. Pick a function on the map to change the destination.', 'note web-help');
    return [row, summary, ...(steps.length ? [chain] : []), panel, hint];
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
  if (mode !== 'path') byId('route-status').textContent = '';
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
  bare = hide; selected = named(name); mode = view; routeIndex = 0;
  if (to) target = named(to);
  showList(); show(); reveal();
});
for (const b of all('[data-mode]')) b.addEventListener('click', () => { mode = b.dataset.mode; show(); });
byId('find').addEventListener('input', showList);
byId('bare').addEventListener('change', e => { bare = e.target.checked; showList(); show(); });
byId('selected').tabIndex = -1;
showList(); show();
byId('lab').hidden = false;
// Switch layout on resize without resetting the chosen path.
new ResizeObserver(() => {
  const graph = byId('answer').querySelector('.call-web');
  if (graph && graph.classList.contains('compact') !== (byId('answer').clientWidth < 620)) {
    const focused = graph.querySelector(':focus')?.dataset.id;
    const steps = shortestRoutes(selected, target)[routeIndex] || [];
    const replacement = callWeb(steps);
    graph.replaceWith(replacement);
    if (focused) replacement.querySelector('[data-id="' + focused + '"]').focus({ preventScroll: true });
  }
}).observe(byId('answer'));
document.querySelector('.tasks').hidden = false;
if (location.hash === '#route') document.querySelector('[data-task=loot]').click();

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

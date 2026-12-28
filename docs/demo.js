'use strict';
// Hand-written teaching examples. They come from no real program and no decompiler.
const examples = {
  evaluate: {
    about: 'Turns a raw number into pass or fail.',
    calls: ['limit', 'grade'],
    c: 'int evaluate(int x) {\n    int score = limit(x);\n    return grade(score);\n}',
    asm: 'sub   rsp, 40\ncall  limit\nmov   ecx, eax\ncall  grade\nadd   rsp, 40\nret'
  },
  limit: {
    about: 'Keeps a number between 0 and 100.',
    calls: ['floor0', 'cap100'],
    c: 'int limit(int x) {\n    return cap100(floor0(x));\n}',
    asm: 'sub   rsp, 40\ncall  floor0\nmov   ecx, eax\ncall  cap100\nadd   rsp, 40\nret'
  },
  grade: {
    about: 'Says 1 (pass) for 50 or more, otherwise 0.',
    calls: [],
    c: 'int grade(int score) {\n    return score >= 50;\n}',
    asm: 'xor   eax, eax\ncmp   ecx, 50\nsetge al\nret'
  },
  floor0: {
    about: 'Turns negative numbers into 0.',
    calls: [],
    c: 'int floor0(int x) {\n    return x < 0 ? 0 : x;\n}',
    asm: 'xor   eax, eax\ntest  ecx, ecx\ncmovg eax, ecx\nret'
  },
  cap100: {
    about: 'Turns numbers above 100 into 100.',
    calls: [],
    c: 'int cap100(int x) {\n    return x > 100 ? 100 : x;\n}',
    asm: 'mov   eax, 100\ncmp   ecx, eax\ncmovl eax, ecx\nret'
  }
};

const all = selector => [...document.querySelectorAll(selector)];
const byId = id => document.getElementById(id);
const el = (tag, text, className = '') => Object.assign(document.createElement(tag), { textContent: text, className });
const press = (selector, key, value) => {
  for (const b of all(selector)) b.setAttribute('aria-pressed', b.dataset[key] === value);
};

let selected = 'evaluate';
let view = 'about';

function showFunction() {
  press('[data-fn]', 'fn', selected);
  press('[data-mode]', 'mode', view);
  for (const edge of all('[data-edge]')) {
    edge.classList.toggle('active', edge.dataset.edge.split(' ').includes(selected));
  }
  byId('selected').textContent = selected;
  const isCode = view !== 'about';
  byId('about').hidden = isCode;
  byId('next').hidden = !isCode;
  byId('code').parentElement.hidden = !isCode;
  byId('what').textContent = examples[selected].about;
  byId('callers').textContent = Object.keys(examples).filter(k => examples[k].calls.includes(selected)).join(', ') || 'nothing (this is where it starts)';
  byId('callees').textContent = examples[selected].calls.join(', ') || 'nothing';
  if (!isCode) return;
  byId('code').replaceChildren(...examples[selected][view].split('\n').map((text, i) => {
    const row = el('span', '', 'line');
    row.dataset.line = i + 1;
    for (const word of text.split(/(\b\w+\b)/)) {
      const kind = Object.hasOwn(examples, word) ? 'fn'
        : /^\d+$/.test(word) ? 'num'
        : /^(int|return|sub|add|call|mov|ret|xor|cmp|setge|test|cmovg|cmovl)$/.test(word) ? 'kw' : '';
      row.append(el('span', word, kind));
    }
    return row;
  }));
}
for (const b of all('[data-fn], [data-mode]')) {
  b.addEventListener('click', () => {
    selected = b.dataset.fn || selected;
    view = b.dataset.mode || view;
    showFunction();
  });
}
showFunction();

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

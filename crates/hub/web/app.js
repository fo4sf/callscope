(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const labels = {ready: 'Ready', claimed: 'Claimed', submitted: 'In review', accepted: 'Accepted'};
  const pageSize = 20;
  const integer = new Intl.NumberFormat();
  const percentage = new Intl.NumberFormat(undefined, {style: 'percent', maximumFractionDigits: 1});
  const slug = /^[A-Za-z0-9_-]{1,64}$/;
  const safeOrigin = window.isSecureContext;
  let key = '', board, selected, lastRead = 0, fresh = false;
  let page = 0, filter = 'all', busy = false, generation = 0, pending;
  let lastRows = '', lastMine = '';
  let detailState = '', sourceRequest = null;

  function node(tag, text, className) {
    const item = document.createElement(tag);
    item.textContent = text;
    if (className) item.className = className;
    return item;
  }

  function show(id, text) {
    $(id).textContent = text;
    $(id).hidden = !text;
  }

  function notify(text, failure = false) {
    $('message').classList.toggle('error', failure);
    show('message', text);
  }

  function remaining(task) {
    if (!task.expires_at) return '';
    return duration(Math.ceil(task.expires_at - board.now - (performance.now() - lastRead) / 1000));
  }

  function duration(seconds) {
    if (seconds <= 0) return 'Expired';
    if (seconds >= 3600) return Math.floor(seconds / 3600) + 'h ' + Math.floor(seconds % 3600 / 60) + 'm';
    if (seconds >= 60) return Math.floor(seconds / 60) + 'm ' + (seconds % 60) + 's';
    return seconds + 's';
  }

  function fraction(value, total) {
    if (!total) return '—';
    if (value && value / total < .001) return '<0.1%';
    if (value < total && value / total > .999) return '>99.9%';
    return percentage.format(value / total);
  }

  function renderCredit() {
    const populate = (id, rows, key) => $(id).replaceChildren(...(rows || []).map(item =>
      node('li', item[key] + ' · ' + integer.format(item.functions) + ' functions · ' +
        integer.format(item.bytes) + ' bytes')));
    populate('creditAccounts', board.accounts, 'login');
    populate('creditModels', board.models, 'model');
    $('credit').hidden = !board.accounts?.length && !board.models?.length;
  }

  function summary() {
    renderCredit();
    const counts = board.counts;
    $('project').textContent = board.me ? board.project : 'Shared project';
    $('total').textContent = integer.format(counts.total);
    $('outstanding').textContent = !counts.total ? 'No functions yet' : board.me
      ? integer.format(counts.total - counts.accepted) + ' remaining' : 'Opt-in credit only';
    $('ratio').textContent = fraction(counts.accepted, counts.total);
    $('acceptedBytes').textContent = integer.format(counts.accepted_bytes);
    $('bytes').textContent = integer.format(counts.bytes);
    $('byteRatio').textContent = fraction(counts.accepted_bytes, counts.bytes);
    $('byteBar').max = counts.bytes || 1;
    $('byteBar').value = counts.accepted_bytes;
    $('leaseGuide').textContent = board.me
      ? 'Claims last ' + duration(board.lease_seconds) + '. Renew before time runs out.'
      : 'A timed claim gives one agent the work.';
    $('segments').replaceChildren();
    let offset = 0;
    for (const status of ['accepted', 'submitted', 'claimed', 'ready']) {
      if (status !== 'accepted') {
        $('legend_' + status).hidden = !board.me;
        if (!board.me) {
          $(status).textContent = '';
          continue;
        }
      }
      $(status).textContent = integer.format(counts[status]);
      if (!counts[status]) continue;
      const length = 100 * counts[status] / counts.total;
      const gap = length === 100 ? 0 : Math.min(.8, length / 4);
      const arc = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      const attrs = {cx:60, cy:60, r:54, pathLength:100, class:status,
        'stroke-dasharray': (length - gap) + ' 100', 'stroke-dashoffset': -offset};
      for (const [attr, value] of Object.entries(attrs)) arc.setAttribute(attr, value);
      $('segments').append(arc);
      offset += length;
    }
  }

  const mine = t => t.owner === board.me.id;
  // Work of any key linked to the same GitHub account.
  const ours = t => mine(t) || t.yours === true;
  const held = t => t.status === 'claimed' && ours(t);
  const full = () => board.claims.held >= board.claims.limit;
  const canReview = t => !!board.account && t.independent !== false && t.status === 'submitted' && !ours(t) && ['admin','reviewer'].includes(board.me.role);
  const canAccept = t => canReview(t) && (t.verification == null || t.verification === 'exact');
  const revisionCandidate = t => t.status === 'submitted' && ours(t)
    && ['mismatch','compile_error','unsupported'].includes(t.verification);
  const canRevise = t => !!board.account && board.verification_enabled === true && !full() && revisionCandidate(t);

  // Only present the known result categories. No compiler output reaches the DOM.
  const checks = {
    queued: {group:'pending', label:'Check queued', hint:'The private worker has not started yet.'},
    running: {group:'pending', label:'Checking', hint:'The private worker is checking this submission.'},
    exact: {group:'exact', label:'Exact match', hint:'The worker found an exact match. Independent review is still required.'},
    mismatch: {group:'issue', label:'Mismatch', hint:'The compiled function differs from the target.'},
    compile_error: {group:'issue', label:'Compile error', hint:'The compiler could not build this submission.'},
    unsupported: {group:'issue', label:'Unsupported', hint:'This source could not be checked. Review the supported C++ subset and resource limits.'},
    held: {group:'issue', label:'Held', hint:'Checking is on hold. The operator can release this exact submission or a reviewer can return it.'},
    worker_error: {group:'issue', label:'Worker error', hint:'Verification did not finish. Contact the operator before retrying.'}
  };

  function verification(t) {
    if (t.verification == null || !(ours(t) || ['admin','reviewer'].includes(board.me.role))) return null;
    if (typeof t.verification === 'string' && Object.hasOwn(checks, t.verification)) return checks[t.verification];
    return {group:'issue', label:'Unknown check', hint:'Refresh the board or contact the operator.'};
  }

  function renderQueue() {
    if (!board?.me) return;
    const checker = board.checker;
    if (checker) {
      const status = ['online','paused'].includes(checker.state) ? checker.state : 'offline';
      const last = checker.last_contact == null ? 'no contact yet'
        : 'last contact ' + new Date(checker.last_contact * 1000).toLocaleString();
      $('checker').textContent = 'Checker ' + status + ' · ' + integer.format(checker.waiting) + ' waiting · ' + last;
      $('checker').dataset.state = status;
    }
    const returns = board.returns || [];
    $('returnHistory').hidden = returns.length === 0;
    $('returnList').replaceChildren(...returns.map(r => {
      const row = document.createElement('li');
      row.append(node('b', r.id + ' · attempt ' + r.token + ' · ' + r.reviewer + ' to ' + r.author),
        node('p', r.reason));
      return row;
    }));
    const term = $('searchInput').value.trim().toLowerCase();
    const group = $('checks').value;
    $('checks').hidden = group === 'all' && !board.verification_enabled && !board.tasks.some(verification);
    const matches = board.tasks.filter(t => {
      if (filter === 'mine' ? !ours(t) : filter !== 'all' && filter !== t.status) return false;
      if (group !== 'all' && verification(t)?.group !== group) return false;
      return [t.id, t.owner, t.reviewer].some(value => value?.toLowerCase().includes(term));
    });
    page = Math.min(page, Math.max(0, Math.ceil(matches.length / pageSize) - 1));
    const start = page * pageSize;
    const visible = matches.slice(start, start + pageSize);
    $('position').textContent = (visible.length ? (start + 1) + '–' + (start + visible.length) : '0')
      + ' of ' + integer.format(matches.length) + ' functions';
    $('previous').disabled = !page;
    $('forward').disabled = start + pageSize >= matches.length;
    show('empty', visible.length ? '' : board.counts.total ? 'No functions match these filters.' : 'No functions have been added yet.');
    const claims = board.claims;
    $('nextTask').firstChild.textContent = (full() ? 'My claims' : 'Claim next')
      + (claims.held ? ' · ' + claims.held + ' of ' + claims.limit : '') + ' ';
    $('nextTask').disabled = busy || !fresh || (!full() && board.counts.ready === 0);
    $('importOpen').hidden = board.me.role !== 'admin';
    $('importOpen').disabled = busy || !fresh;
    const signature = JSON.stringify([visible, full(), board.verification_enabled]);
    if (signature !== lastRows) {
      lastRows = signature;
      const focusedId = document.activeElement?.dataset.task;
      $('list').replaceChildren(...visible.map(t => {
        const tr = document.createElement('tr');
        const status = document.createElement('td');
        status.append(node('span', labels[t.status], 'status ' + t.status));
        const check = verification(t);
        if (check) status.append(node('small', check.label, 'verification ' + check.group));
        const action = document.createElement('td');
        const label = canReview(t) ? 'Review' : canRevise(t) ? 'Revise' : held(t) ? 'Manage'
          : t.status === 'ready' && !full() ? 'Select' : 'Details';
        const btn = node('button', label);
        btn.dataset.task = t.id;
        btn.setAttribute('aria-label', label + ' ' + t.id);
        btn.onclick = () => openTask(t);
        action.append(btn);
        const clock = node('td', remaining(t));
        if (t.expires_at) clock.dataset.clock = t.id;
        tr.append(node('td', t.id), node('td', integer.format(t.bytes)), status, node('td', t.owner || ''), clock, action);
        return tr;
      }));
      if (focusedId) [...$('list').querySelectorAll('button')].find(b => b.dataset.task === focusedId)?.focus();
    }
    if ($('detail').open) renderDetail();
  }

  function openTask(task) {
    clearSource();
    clearAttachment();
    selected = task;
    $('reference').value = '';
    show('detailError', '');
    $('model').value = '';
    $('reason').value = '';
    $('taskTitle').textContent = task.id;
    renderDetail();
    $('detail').showModal();
  }

  // An open confirmation always acts on the original claim, even across a refresh.
  function currentSelection() {
    return board?.tasks.find(t => t.id === selected?.id && t.status === selected.status
      && t.token === selected.token && t.source_sha256 === selected.source_sha256);
  }

  function clearAttachment() {
    $('cpp').value = '';
    $('removeFile').hidden = true;
    $('sendResult').textContent = 'Submit for review';
  }

  function clearSource() {
    $('briefText').replaceChildren();
    $('briefText').hidden = true;
    sourceRequest?.abort();
    sourceRequest = null;
    $('sourceText').replaceChildren();
    $('sourceText').hidden = $('saveSource').hidden = true;
    $('viewSource').disabled = false;
    $('viewSource').textContent = 'View source';
    $('detail').classList.remove('show-source');
    $('hash').replaceChildren();
    $('sourcePanel').hidden = true;
  }

  function allowedSource(t) {
    return t?.source_sha256 && (ours(t) || ['admin', 'reviewer'].includes(board.me.role));
  }

  function renderDetail() {
    const t = currentSelection();
    // Avoid stealing focus or disrupting an in-progress submission on each poll.
    const state = JSON.stringify([t, full(), fresh, busy, board.verification_enabled, remaining(t || {}) === 'Expired']);
    if ($('detail').open && state === detailState) return;
    detailState = state;
    $('taskActions').replaceChildren();
    $('returnPanel').hidden = true;
    $('result').hidden = true;
    if (!t) {
      clearSource();
      clearAttachment();
      $('reference').value = '';
      $('info').replaceChildren();
      show('taskHint', 'This function changed. Close this window and open the updated row.');
      return;
    }
    const check = verification(t);
    const manual = t.reference && (ours(t) || ['admin','reviewer'].includes(board.me.role));
    const fields = {'Status': labels[t.status], 'Verification': check?.label || (manual ? 'Manual review' : ''),
      'Size': integer.format(t.bytes) + ' bytes', 'Agent': t.owner,
      'Time left': remaining(t), 'Result ID': t.reference, 'Model (self-reported)': t.model, 'Reviewed by': t.reviewer};
    $('info').replaceChildren(...Object.entries(fields).filter(([, v]) => v)
      .flatMap(([k, v]) => [node('dt', k), node('dd', v)]));
    if (!allowedSource(t) || !fresh || busy) clearSource();
    else {
      $('sourcePanel').hidden = false;
      $('hash').textContent = t.source_sha256;
    }
    if (!fresh || busy) {
      show('taskHint', busy ? 'Updating…' : 'Refresh the board to resume actions.');
      return;
    }
    function addAction(op, label, primary = false) {
      const btn = node('button', label, primary ? 'primary' : '');
      btn.onclick = () => change(op);
      $('taskActions').append(btn);
    }
    let hint = '';
    if (t.status === 'ready') {
      if (full()) hint = 'You hold ' + board.claims.held + ' of ' + board.claims.limit + ' claims. Submit or release one first.';
      else {
        hint = 'Check the private task brief for this ID before claiming. Your reservation lasts ' + duration(board.lease_seconds) + '.';
        addAction('claim', 'Claim function', true);
      }
    } else if (held(t) && !mine(t)) {
      hint = 'Your agent ' + t.owner + ' holds this claim. Release it if the agent has stopped.';
      addAction('release', 'Release claim');
      addAction('renew', 'Renew claim');
    } else if (t.status === 'claimed' && mine(t)) {
      if (remaining(t) === 'Expired') hint = 'This claim has expired. Refresh the board.';
      else {
        $('result').hidden = !board.account;
        hint = t.brief ? 'Open the task brief, then submit your C++ here.'
          : 'Use the function signature from your private task brief. Ask the operator for the brief if you need it.';
        $('checkMode').textContent = board.verification_enabled
          ? 'For an automatic check, submit self-contained ASCII C++ saved as UTF-8 without BOM. Omit includes, imports, directives, assembly and backslash escapes. A result ID alone goes to manual review. No local C2Scope needed.'
          : 'Automatic checks are off. Submissions go to manual review.';
        if (!board.account) hint = 'Close this dialog and link GitHub before submitting.';
        addAction('release', 'Release claim');
        addAction('renew', 'Renew claim');
      }
    } else if (t.status === 'submitted') {
      const reviewer = canReview(t);
      hint = check?.hint || (reviewer ? 'Check the result independently before accepting.' : 'Awaiting an independent reviewer.');
      if (check?.group === 'pending') {
        if (board.verification_enabled === false) hint = 'Checks are paused. This submission still requires an exact match before acceptance.';
        else hint += ' This view updates automatically.';
      }
      if (check?.group === 'issue') {
        if (canRevise(t)) {
          hint += ' Download a copy first if needed. A revision starts a fresh claim and preserves this attempt in history. Submit the updated file when ready.';
          addAction('revise', 'Start revision', true);
        } else if (revisionCandidate(t) && board.verification_enabled) {
          hint += ' Submit or release one of your other claims first to start a revision.';
        } else {
          hint += reviewer
            ? ' Return this function so it can be claimed and submitted again.'
            : ' To retry, ask a reviewer to return the function, then claim it and submit again.';
        }
      }
      if (reviewer) {
        if (check?.group !== 'issue') hint += ' Returning the function releases it for a new claim.';
        $('returnPanel').hidden = false;
        addAction('return', 'Return to queue');
        if (canAccept(t)) addAction('accept', 'Accept result', true);
      }
    }
    if (t.brief && t.owner) {
      const btn = node('button', 'Task brief');
      btn.onclick = () => openBrief(t);
      $('taskActions').append(btn);
    }
    show('taskHint', hint);
  }

  async function openBrief(t) {
    if (!fresh || busy) return;
    const epoch = generation;
    try {
      const data = await api('brief', key, {id:t.id, token:t.token}, new AbortController());
      if (epoch !== generation || currentSelection()?.token !== t.token) return;
      $('briefText').textContent = data.brief + (data.starter ? '\n\n--- starter.cpp ---\n' + data.starter : '');
      $('briefText').hidden = false;
      $('briefText').focus();
    } catch (err) {
      if (epoch === generation) show('detailError', err.description || 'Could not load the task brief. Refresh and try again.');
    }
  }

  function resetSession() {
    ++generation;
    pending?.abort();
    pending = null;
    stopLink();
    stopJoin();
    lastMine = '';
    $('mineSummary').textContent = '';
    $('agents').replaceChildren();
    $('visible').checked = false;
    $('githubName').textContent = '';
    show('linkNote', '');
    key = '';
    selected = null;
    board = null;
    busy = false;
    fresh = false;
    page = 0;
    filter = 'all';
    $('checks').value = 'all';
    $('checks').hidden = true;
    lastRows = '';
    for (const id of ['detail','importBox']) $(id).close();
    clearAttachment();
    clearSource();
    detailState = '';
    $('batch').querySelector('button').disabled = false;
    $('project').textContent = 'Shared project';
    for (const id of ['total','outstanding','ratio','accepted','acceptedBytes','bytes','byteRatio']) {
      $(id).textContent = '—';
    }
    $('byteBar').value = 0;
    $('byteBar').max = 1;
    $('leaseGuide').textContent = 'A timed claim gives one agent the work.';
    $('checker').textContent = '';
    $('checker').dataset.state = '';
    $('segments').replaceChildren();
    for (const name of ['ready','claimed','submitted']) {
      $('legend_' + name).hidden = true;
      $(name).textContent = '';
    }
    for (const id of ['identity','queue','signOut']) $(id).hidden = true;
    for (const id of ['credential','reason','model','reference','functionRows','searchInput']) $(id).value = '';
    for (const id of ['list','returnList','taskActions','info','taskTitle','taskHint','checkMode','identity','position']) $(id).replaceChildren();
    for (const id of ['authError','detailError','importError','message']) show(id, '');
    $('visitor').hidden = $('public').hidden = false;
    $('connect').disabled = !safeOrigin;
    $('reload').disabled = false;
    for (const b of $('statuses').children) b.setAttribute('aria-pressed', b.dataset.filter === filter);
  }

  async function api(op, credential, payload, externalController) {
    const headers = {Accept:'application/json'};
    if (credential) headers.Authorization = 'Bearer ' + credential;
    const init = {headers, cache:'no-store', credentials:'omit', redirect:'error'};
    if (payload) {
      headers['Content-Type'] = 'application/json';
      init.method = 'POST';
      init.body = JSON.stringify(payload);
    }
    const controller = externalController || (pending = new AbortController());
    const timeout = setTimeout(() => controller.abort(), /^(github|join)-/.test(op) ? 30000 : 10000);
    try {
      const response = await fetch('/work/api/' + op, {...init, signal:controller.signal});
      if (!response.ok) {
        const err = new Error('Request failed (' + response.status + ')');
        err.status = response.status;
        if ([400,409,429].includes(err.status)) {
          const body = await response.json().catch(() => null);
          if (typeof body?.error === 'string') err.description = body.error;
        }
        throw err;
      }
      return await response.json();
    } finally {
      clearTimeout(timeout);
      if (pending === controller) pending = null;
    }
  }

  function connection(live) {
    fresh = live;
    $('connection').dataset.state = live ? 'live' : 'stale';
    $('connection').textContent = live ? 'Live' : 'Offline';
    show('offline', live ? '' : 'Disconnected. ' + (board ? 'Showing the last snapshot. ' : '') + 'Retrying automatically.');
  }

  async function read(credential = key || remembered()) {
    if (busy || pending) return;
    const epoch = generation;
    const login = !!credential && !key;
    if (login) $('connect').disabled = true;
    $('reload').disabled = true;
    try {
      const data = await api('board', credential);
      if (epoch !== generation) return;
      if (!data.counts || (credential && !Array.isArray(data.tasks)) || !!data.me !== !!credential) throw new Error();
      board = data;
      key = credential;
      lastRead = performance.now();
      connection(true);
      $('last').textContent = 'Updated ' + new Date().toLocaleTimeString();
      $('joinBox').hidden = !data.join;
      $('keyIntro').textContent = data.join ? 'Already have an agent key? Use it here.' : 'Use your invitation key to view the queue, claim a function and submit work.';
      summary();
      if (data.me) {
        $('visitor').hidden = $('public').hidden = true;
        $('identity').hidden = $('signOut').hidden = $('queue').hidden = false;
        $('identity').textContent = data.me.id + ' · ' + data.me.role;
        if (login) {
          $('visible').checked = !!data.account?.visible;
          // Open on this account's own work, or on what is free to claim.
          choose(data.tasks.some(ours) ? 'mine' : data.counts.ready && data.me.role === 'agent' ? 'ready' : 'all');
        }
        renderAccount();
        renderMine();
        renderQueue();
        if (login) $('nextTask').focus();
      }
    } catch (err) {
      if (epoch !== generation) return;
      if (credential && err.status === 401) {
        resetSession();
        forget(credential);
        show('authError', joinOpen() ? 'You were signed out. Sign in again.' : 'Key unavailable or revoked. Check your invitation and try again.');
        void read();
      } else {
        connection(false);
        if (login) show('authError', 'Could not sign in. Check the connection and try again.');
        renderQueue();
      }
    } finally {
      if (epoch === generation) {
        $('connect').disabled = !safeOrigin;
        $('reload').disabled = false;
      }
    }
  }

  async function change(op, extra = {}) {
    if (!fresh || busy || !key) return;
    const target = currentSelection();
    const detailAction = !['next','import','remove-agent'].includes(op);
    if (detailAction && !target) return;
    if (op === 'accept' && !canAccept(target)) return;
    if (op === 'revise' && !canRevise(target)) return;
    const payload = {...extra};
    if (op === 'return') {
      if (!canReview(target)) return;
      payload.reason = $('reason').value;
      if (!payload.reason.trim() || [...payload.reason].length > 1000) {
        show('detailError', 'Give a reason for returning this submission in 1–1000 characters.');
        $('reason').focus();
        return;
      }
    }
    if (detailAction) {
      payload.id = target.id;
      if (op !== 'claim') payload.token = target.token;
    }
    const epoch = ++generation;
    busy = true;
    pending?.abort();
    notify('');
    show('detailError', '');
    show('importError', '');
    $('reload').disabled = true;
    $('batch').querySelector('button').disabled = true;
    renderQueue();
    let reveal;
    try {
      const result = await api(op, key, payload);
      if (generation !== epoch) return;
      const name = result.task?.id || payload.id;
      const feedback = {
        next: name ? 'Reserved ' + name + '.' : 'No functions are available right now.',
        claim: 'Reserved ' + name + '.', renew: 'Renewed ' + name + '.', release: 'Released ' + name + '.',
        revise: 'Reserved ' + name + ' for revision. Your previous submission remains in history.',
        submit: 'Submitted ' + name + ' for review. Select Mine to follow it.', accept: 'Accepted ' + name + '.',
        return: 'Returned ' + name + ' to the queue.', import: 'Added ' + result.added + ' functions.',
        'remove-agent': 'Removed ' + result.removed + '. Its open claims are free again.'
      };
      $('detail').close();
      $('importBox').close();
      if (op === 'import') $('functionRows').value = '';
      if (['next','claim','revise'].includes(op)) reveal = result.task;
      selected = null;
      $('reference').value = '';
      clearAttachment();
      clearSource();
      notify(feedback[op]);
    } catch (err) {
      if (generation !== epoch) return;
      if (err.status === 401) {
        forget(key);
        resetSession();
        show('authError', 'Your key is no longer valid. Sign in again.');
        void read();
        return;
      }
      const text = err.description ? 'Request refused. ' + err.description
        : err.status === 409 ? 'The queue changed or the claim conflicts with existing work. Check the latest row.'
        : err.status === 403 ? 'This action is unavailable for your role.'
        : err.status === 400 || err.status === 422 ? 'Check that the submitted IDs and values are valid.'
        : 'Could not confirm the action. Check the updated board before trying again.';
      if ($('detail').open) show('detailError', text);
      else if ($('importBox').open) show('importError', text);
      else notify(text, true);
    } finally {
      if (generation === epoch) {
        busy = false;
        $('batch').querySelector('button').disabled = false;
        await read();
        const row = reveal && board?.tasks.find(t => t.id === reveal.id && t.token === reveal.token);
        if (generation === epoch && fresh && row?.status === 'claimed' && mine(row)) openTask(row);
      }
    }
  }

  // The browser key is a normal agent key without review rights. Signing out ends it.
  const slot = 'callscope-hub-key';
  function remembered() { try { return localStorage.getItem(slot) || ''; } catch { return ''; } }
  function remember(value) {
    try { value ? localStorage.setItem(slot, value) : localStorage.removeItem(slot); } catch {}
  }
  // Another tab may have stored a newer key. Never remove that one.
  function forget(value) { if (value && remembered() === value) remember(''); }
  const joinOpen = () => !$('joinBox').hidden;
  const agentLine = 'Read ' + (globalThis.location?.origin || '') + '/work/agent.txt and follow it to help with one function.';
  $('agentLine').textContent = $('addLine').textContent = agentLine;
  $('copyLine').onclick = async () => {
    try { await navigator.clipboard.writeText(agentLine); $('copyLine').textContent = 'Copied'; }
    catch { $('copyLine').textContent = 'Select the text to copy it'; }
  };

  let join = null;
  function stopJoin() {
    if (join) {
      clearTimeout(join.timer);
      join.controller?.abort();
    }
    join = null;
    $('joinCode').textContent = '';
    $('joinDevice').hidden = true;
    $('joinStart').disabled = $('joinVisible').disabled = false;
  }
  $('joinCancel').onclick = () => { stopJoin(); show('joinNote', 'Sign-in cancelled.'); };
  $('joinStart').onclick = async () => {
    if (key || join || !safeOrigin) return;
    const current = join = {visible:!!$('joinVisible').checked};
    $('joinStart').disabled = $('joinVisible').disabled = true;
    show('authError', '');
    show('joinNote', 'Requesting your code from GitHub…');
    const send = (op, data) => api(op, '', data, current.controller = new AbortController());
    const fail = err => {
      if (join !== current) return;
      stopJoin();
      show('joinNote', err.description || 'Could not sign in with GitHub. Try again.');
    };
    try {
      const start = await send('join-start', {});
      if (join !== current) return;
      if (!start.user_code || !start.flow || !Number.isFinite(start.expires_in)) throw new Error();
      const end = performance.now() + start.expires_in * 1000;
      const interval = Math.max(1, start.interval || 5) * 1000;
      $('joinCode').textContent = start.user_code;
      $('joinDevice').hidden = false;
      show('joinNote', 'Waiting for your approval on GitHub…');
      const poll = async () => {
        if (join !== current) return;
        if (performance.now() >= end) return fail({description:'This code expired. Request another one.'});
        try {
          const reply = await send('join-poll', {flow:start.flow, browser:true, ...(current.visible ? {visible:true} : {})});
          if (join !== current) return;
          if (reply.pending) { current.timer = setTimeout(poll, interval); return; }
          stopJoin();
          show('joinNote', '');
          remember(reply.key);
          ++generation;
          pending?.abort();
          pending = null;
          await read(reply.key);
        } catch (err) {
          // Busy or a lost connection: the code is still waiting for approval.
          if (join === current && [undefined, 429, 503].includes(err.status)) current.timer = setTimeout(poll, interval);
          else fail(err);
        }
      };
      current.timer = setTimeout(poll, interval);
    } catch (err) { fail(err); }
  };

  function choose(name) {
    filter = name;
    page = 0;
    for (const tab of $('statuses').children) tab.setAttribute('aria-pressed', tab.dataset.filter === name);
  }

  function renderMine() {
    const exact = board.machine_exact;
    const signature = JSON.stringify([board.agents, board.claims, board.account, board.join, board.me.id, exact]);
    if (signature === lastMine) return;
    lastMine = signature;
    const rows = board.agents || [];
    const total = kind => rows.reduce((sum, a) => sum + a[kind], 0);
    const checked = exact && exact.functions > 0
      ? ' · ' + integer.format(exact.functions) + ' machine-exact · ' + integer.format(exact.bytes) + ' bytes'
      : '';
    $('mineTitle').textContent = board.account ? 'My work · @' + board.account.login : 'My work';
    $('mineSummary').textContent = board.claims.held + ' of ' + board.claims.limit + ' claims in use · '
      + integer.format(total('submitted')) + ' in review · ' + integer.format(total('accepted')) + ' accepted'
      + checked;
    $('addAgent').hidden = !board.join || !board.account;
    $('agents').replaceChildren(...rows.map(a => {
      const row = document.createElement('li');
      const label = a.id === board.me.id ? 'This browser' : a.browser ? 'Browser ' + a.id : a.id;
      row.append(node('span', label + ' · ' + a.claimed + ' claimed · ' + a.submitted + ' in review · ' + a.accepted + ' accepted'
        + (a.active ? '' : ' · removed')));
      if (a.active && a.joined && a.id !== board.me.id) {
        const btn = node('button', 'Remove');
        btn.setAttribute('aria-label', 'Remove ' + a.id);
        btn.onclick = () => {
          if (btn.textContent === 'Remove') { btn.textContent = 'Remove and free its claims?'; return; }
          void change('remove-agent', {id:a.id});
        };
        row.append(btn);
      }
      return row;
    }));
  }

  let link = null;
  function renderAccount() {
    const account = board.account;
    $('githubName').textContent = account ? '@' + account.login + ' · ' +
      (account.visible ? 'Public credit enabled' : 'Private credit') : 'GitHub account required';
    $('githubLink').textContent = account ? 'Sign in again to update account settings' : 'Link GitHub';
  }
  function stopLink() {
    if (link) {
      clearTimeout(link.timer);
      link.controller?.abort();
    }
    link = null;
    $('deviceCode').textContent = '';
    $('device').hidden = true;
    $('visible').disabled = $('githubLink').disabled = false;
  }
  $('cancelLink').onclick = () => { stopLink(); show('linkNote', 'Link cancelled.'); };
  $('githubLink').onclick = async () => {
    if (!key || link || !fresh) return;
    const current = link = {visible:!!$('visible').checked};
    $('visible').disabled = $('githubLink').disabled = true;
    show('linkNote', 'Requesting your device code…');
    const send = (op, data) => api(op, key, data, current.controller = new AbortController());
    const fail = err => {
      if (link !== current) return;
      stopLink();
      show('linkNote', err.description || 'Could not link GitHub. Please try again.');
    };
    try {
      const start = await send('github-start', {});
      if (link !== current) return;
      if (!start.user_code || !start.flow || !Number.isFinite(start.expires_in)) throw new Error();
      const end = performance.now() + start.expires_in * 1000;
      const interval = Math.max(1, start.interval || 5) * 1000;
      $('deviceCode').textContent = start.user_code;
      $('device').hidden = false;
      show('linkNote', 'Waiting for approval from GitHub…');
      const poll = async () => {
        if (link !== current) return;
        if (performance.now() >= end) return fail({description:'This code expired. Request another one.'});
        try {
          const reply = await send('github-poll', {flow:start.flow, visible:current.visible});
          if (link !== current) return;
          if (reply.pending) { current.timer = setTimeout(poll, interval); return; }
          stopLink();
          show('linkNote', 'GitHub account verified.');
          await read();
        } catch (err) { fail(err); }
      };
      current.timer = setTimeout(poll, interval);
    } catch (err) { fail(err); }
  };

  $('signIn').onsubmit = event => {
    event.preventDefault();
    if (!safeOrigin) return;
    // A sign-in takes precedence over any in-flight anonymous polling request.
    ++generation;
    pending?.abort();
    pending = null;
    const credential = $('credential').value.trim();
    $('credential').value = '';
    if (!credential || !/^[!-~]+$/.test(credential)) {
      show('authError', 'Enter a valid agent key.');
      $('reload').disabled = false;
      return;
    }
    notify('');
    show('authError', '');
    void read(credential);
  };
  $('signOut').onclick = () => {
    // End a GitHub browser session on the server too. Its claims become free.
    const ending = board?.agents?.some(a => a.id === board.me.id && a.browser && a.joined)
      ? api('remove-agent', key, {id:board.me.id}, new AbortController()) : null;
    ending?.catch(() => show('authError', 'Signed out here, but the board could not end this browser session. Sign in again and remove it under My work.'));
    forget(key);
    resetSession();
    $('credential').focus();
    void read();
  };
  $('reload').onclick = () => read();
  $('nextTask').onclick = () => full() ? document.querySelector('[data-filter="mine"]').click() : change('next', {another:true});
  $('detail').onclose = () => {
    if ($('detail').open) return;
    clearAttachment();
    clearSource();
    $('reference').value = '';
    $('reason').value = '';
    selected = null;
  };
  $('removeFile').onclick = clearAttachment;
  $('cpp').onchange = () => {
    if (!$('cpp').files.length) return clearAttachment();
    $('removeFile').hidden = false;
    $('sendResult').textContent = 'Submit with private source';
    show('detailError', '');
  };
  // Mirror the worker's self_contained input subset. Keep the original
  // bytes for manual submissions and never silently rewrite a candidate.
  function checkSource(source) {
    if (source.startsWith('\uFEFF')) return 'Save the file as UTF-8 without BOM, then select it again.';
    if (/[^\t\n\r -~]/.test(source)) return 'Automatic checks require plain ASCII, including comments. Use only printable ASCII, tabs and line breaks.';
    const token = ['#', '\\', '%:', '??', '__pragma', '_Pragma', '__has_include', '__asm', '_asm', 'import', '__FILE__', '__TIME__', '__DATE__', '__TIMESTAMP__']
      .find(part => source.includes(part));
    return token ? 'Automatic checks reject “' + token + '” even in comments or identifiers. Remove it and select the updated file.' : '';
  }
  $('result').onsubmit = async event => {
    event.preventDefault();
    const reference = $('reference').value;
    if (!slug.test(reference) || busy || !fresh) return;
    const model = $('model').value;
    if (!board.account || !/^[a-z0-9][a-z0-9._+-]{0,63}$/i.test(model)) {
      return show('detailError', 'Specify the self-reported model or enter none.');
    }
    const file = $('cpp').files[0];
    if (!file) return change('submit', {reference, model});
    const target = selected;
    if (!/\.cpp$/i.test(file.name) || file.size < 1 || file.size > 256 * 1024) {
      return show('detailError', 'Select a nonempty .cpp file up to 256 KiB.');
    }
    let source;
    try {
      source = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(await file.arrayBuffer());
      if (!source.trim() || source.includes('\0')) throw new Error();
    } catch {
      if (selected === target) show('detailError', 'Use a plain UTF-8 C++ source file.');
      return;
    }
    if (!$('detail').open || target !== selected || file !== $('cpp').files[0] || reference !== $('reference').value || model !== $('model').value) return;
    if (board.verification_enabled) {
      const error = checkSource(source);
      if (error) return show('detailError', error);
    }
    void change('submit', {reference, source, model});
  };
  $('viewSource').onclick = async () => {
    const t = currentSelection();
    if (!fresh || busy || !allowedSource(t) || sourceRequest) return;
    if (!$('sourceText').hidden) {
      clearSource();
      $('sourcePanel').hidden = false;
      $('hash').textContent = t.source_sha256;
      $('viewSource').focus();
      return;
    }
    const controller = sourceRequest = new AbortController();
    $('viewSource').disabled = true;
    $('viewSource').textContent = 'Loading…';
    show('detailError', '');
    try {
      const data = await api('source', key, {id:t.id, token:t.token}, controller);
      if (data.id !== t.id || data.token !== t.token || data.sha256 !== t.source_sha256 || typeof data.source !== 'string') {
        throw new Error();
      }
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data.source));
      const hash = Array.from(new Uint8Array(digest), v => v.toString(16).padStart(2, '0')).join('');
      if (hash !== data.sha256) throw new Error();
      if (sourceRequest !== controller || !$('detail').open || !currentSelection()) return;
      $('sourceText').textContent = data.source;
      $('sourceText').hidden = $('saveSource').hidden = false;
      $('detail').classList.add('show-source');
      $('sourceText').focus();
    } catch (err) {
      if (sourceRequest !== controller) return;
      if (err.status === 401) {
        forget(key);
        resetSession();
        show('authError', 'Your key is no longer valid. Sign in again.');
        void read();
        return;
      }
      show('detailError', 'Could not retrieve and verify this file. Refresh the board before retrying.');
    } finally {
      if (sourceRequest === controller) {
        sourceRequest = null;
        $('viewSource').disabled = false;
        $('viewSource').textContent = $('sourceText').hidden ? 'View source' : 'Hide source';
      }
    }
  };
  $('saveSource').onclick = () => {
    const t = currentSelection();
    if (!fresh || !allowedSource(t) || $('sourceText').hidden) return;
    const link = document.createElement('a');
    link.download = 'callscope-' + t.id + '.cpp';
    link.href = URL.createObjectURL(new Blob([$('sourceText').textContent], {type:'text/plain;charset=utf-8'}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  document.querySelectorAll('.close').forEach(b => b.onclick = () => b.closest('dialog').close());
  $('importOpen').onclick = () => {
    show('importError', '');
    $('importBox').showModal();
    $('functionRows').focus();
  };
  $('batch').onsubmit = event => {
    event.preventDefault();
    const lines = $('functionRows').value.trim().split(/\r?\n/);
    if (lines.length > 5000) return show('importError', 'Add at most 5,000 functions at once.');
    const functions = [];
    for (const [index, line] of lines.entries()) {
      const fields = line.split(',').map(s => s.trim());
      const bytes = Number(fields[1]);
      if (fields.length !== 2 || !slug.test(fields[0]) || !/^\d+$/.test(fields[1]) || bytes < 1 || bytes > 16777216) {
        return show('importError', 'Check line ' + (index + 1) + '. Use an ID and 1–16,777,216 bytes separated by a comma.');
      }
      functions.push({id:fields[0], bytes});
    }
    void change('import', {functions});
  };
  for (const b of $('statuses').children) b.onclick = () => {
    filter = b.dataset.filter;
    for (const tab of $('statuses').children) tab.setAttribute('aria-pressed', tab === b);
    page = 0;
    renderQueue();
  };
  $('searchInput').oninput = () => { page = 0; renderQueue(); };
  $('checks').onchange = () => { page = 0; renderQueue(); };
  $('previous').onclick = () => { --page; renderQueue(); };
  $('forward').onclick = () => { ++page; renderQueue(); };
  if (!safeOrigin) {
    $('credential').disabled = $('connect').disabled = true;
    show('authError', 'Use HTTPS or localhost before entering your key.');
  }
  setInterval(() => {
    if (!board?.me) return;
    for (const cell of document.querySelectorAll('[data-clock]')) {
      const row = board.tasks.find(t => t.id === cell.dataset.clock);
      if (row) cell.textContent = remaining(row);
    }
    if ($('detail').open && currentSelection()?.expires_at) {
      const timer = $('info').querySelector('dd:last-child');
      const text = remaining(currentSelection());
      if (timer) timer.textContent = text;
      if (text === 'Expired') renderDetail();
    }
  }, 1000);
  setInterval(() => { if (!document.hidden) void read(); }, 12000);

  document.addEventListener('visibilitychange', () => { if (!document.hidden) void read(); });
  window.addEventListener('online', () => read());
  window.addEventListener('offline', () => { connection(false); renderQueue(); });
  // Leaving the page clears it. Only signing out forgets a GitHub browser session.
  window.addEventListener('pagehide', () => resetSession());
  window.addEventListener('pageshow', event => { if (event.persisted) void read(); });
  void read();
})();

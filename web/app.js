(() => {
  'use strict';

  const byId = id => document.getElementById(id);
  const states = new Map([
    ['ok', 'Em dia'], ['warning', 'Alerta'], ['critical', 'Crítico'], ['error', 'Erro'],
  ]);
  const reasons = new Map([
    ['valid', 'Dentro da validade'], ['expiring', 'Próximo do vencimento'],
    ['expired', 'Validade encerrada'], ['not_yet_valid', 'Validade ainda não iniciada'],
    ['invalid_container', 'Contêiner ilegível'],
  ]);
  const dateFormat = options => new Intl.DateTimeFormat('pt-BR', { timeZone: 'UTC', ...options });
  const calendar = dateFormat({ day: '2-digit', month: 'short', year: 'numeric' });
  const hour = dateFormat({ hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const timestamp = dateFormat({ dateStyle: 'short', timeStyle: 'medium' });
  const dayMs = 86400000;
  const offsetLabel = n => n === 0 ? 'Data base' : `+${n} ${n === 1 ? 'dia' : 'dias'}`;
  const text = value => typeof value === 'string' && value.trim().length > 0;
  const dateText = value => text(value) && Number.isFinite(Date.parse(value));
  const natural = value => Number.isSafeInteger(value) && value >= 0;
  const rows = new Map();
  const filters = new Map();
  let catalog;
  let policyId = 'padrao';
  let offset = 0;
  let filter = 'all';
  let selected = null;
  let pending = null;

  const form = byId('login-form');
  const profiles = new Map(Array.from(form.querySelectorAll('input[name="perfil-demo"]'), radio => {
    const label = radio.closest('label');
    return [radio.value, { radio, name: label.querySelector('.profile-name').textContent,
      window: label.querySelector('.profile-window').textContent }];
  }));
  // Preferência de interface desta aba e deste caminho. Não é credencial de acesso.
  const entryKey = `certinel:entrada:v1:${new URL('.', document.baseURI).pathname}`;

  class CatalogError extends Error {}

  function check(condition) {
    if (!condition) throw new CatalogError('O catálogo não tem o formato esperado ou contém amostras incompletas.');
  }

  // Uma célula por (cenário, avanço, política). O índice não avalia certificados.
  function readCatalog(data) {
    check(data?.schema === 1 && dateText(data.base_time));
    const base = new Date(data.base_time);
    check(Array.isArray(data.offsets) && data.offsets.includes(0));
    check(new Set(data.offsets).size === data.offsets.length && data.offsets.every(n =>
      natural(n) && Number.isFinite(new Date(base.getTime() + n * dayMs).getTime())));
    check(Array.isArray(data.policies) && Array.isArray(data.scenarios) && data.scenarios.length > 0);
    const policies = new Map();
    for (const p of data.policies) {
      check(p && text(p.id) && text(p.label) && natural(p.warning_days) && natural(p.critical_days));
      check(!policies.has(p.id));
      policies.set(p.id, p);
    }
    check(policies.has('padrao'));
    const scenes = new Map();
    for (const s of data.scenarios) {
      check(s && [s.id, s.title, s.format, s.detail, s.action].every(text) && !scenes.has(s.id));
      check(Array.isArray(s.samples));
      const cells = new Map(data.offsets.map(n => [n, new Map()]));
      for (const cell of s.samples) {
        const atOffset = cells.get(cell?.offset);
        check(atOffset && policies.has(cell.policy) && !atOffset.has(cell.policy));
        check(states.has(cell.status) && reasons.has(cell.reason));
        check(cell.remaining_seconds === null || Number.isSafeInteger(cell.remaining_seconds));
        check([cell.not_before, cell.not_after].every(v => v === null || dateText(v)));
        atOffset.set(cell.policy, cell);
      }
      for (const atOffset of cells.values()) check(atOffset.size === policies.size);
      scenes.set(s.id, { id: s.id, title: s.title, format: s.format, detail: s.detail, action: s.action, cells });
    }
    return { base, offsets: data.offsets, policies, scenes };
  }

  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function button(className, controls) {
    const node = element('button', className);
    node.type = 'button';
    node.setAttribute('aria-controls', controls);
    return node;
  }

  function buildControls() {
    const policySelect = byId('policy');
    for (const p of catalog.policies.values()) {
      const option = element('option', '', p.label);
      option.value = p.id;
      policySelect.append(option);
    }
    policySelect.value = policyId;
    byId('base-note').textContent = `Data base: ${calendar.format(catalog.base)}, ${hour.format(catalog.base)} UTC.`;
    for (const n of catalog.offsets) {
      const label = element('label', 'offset-choice');
      const radio = element('input');
      radio.type = 'radio';
      radio.name = 'offset';
      radio.value = String(n);
      radio.checked = n === offset;
      radio.addEventListener('change', () => { if (radio.checked) { offset = n; render(); } });
      label.append(radio, element('span', '', offsetLabel(n)));
      byId('offsets').append(label);
    }
    for (const [key, label] of [['all', 'Todos'], ...states]) {
      const control = button('stat', 'scenario-list detail-panel');
      control.dataset.filter = key;
      const count = element('strong', 'stat-count');
      control.append(element('span', 'stat-label', label), count);
      control.addEventListener('click', () => { filter = key; render(); });
      byId('filters').append(control);
      filters.set(key, { control, count });
    }
  }

  function buildRows() {
    const list = byId('scenario-list');
    for (const s of catalog.scenes.values()) {
      const li = element('li');
      const control = button('scenario-button', 'detail-panel');
      control.dataset.scenario = s.id;
      const index = element('span', 'row-index', String(rows.size + 1).padStart(2, '0'));
      index.setAttribute('aria-hidden', 'true');
      const copy = element('span', 'row-copy');
      const meta = element('span', 'row-meta');
      const badge = element('span', 'badge');
      meta.append(element('span', 'row-format', s.format), badge);
      copy.append(element('span', 'row-title', s.title), meta);
      control.append(index, copy);
      control.addEventListener('click', () => { selected = s.id; render(); });
      li.append(control);
      list.append(li);
      rows.set(s.id, { li, control, badge });
    }
  }

  function setBadge(node, key) {
    node.dataset.state = key;
    node.textContent = states.get(key);
  }

  function duration(value) {
    if (value === null) return 'Não disponível';
    let rest = Math.abs(value);
    const parts = [];
    for (const [size, unit] of [[86400, 'd'], [3600, 'h'], [60, 'min'], [1, 's']]) {
      const amount = Math.floor(rest / size);
      if (amount) parts.push(`${amount} ${unit}`);
      rest %= size;
    }
    return (value < 0 ? '-' : '') + (parts.join(' ') || '0 s');
  }

  function showTime(id, value) {
    const target = byId(id);
    if (value === null) { target.textContent = 'Não disponível'; return; }
    const time = element('time', '', timestamp.format(new Date(value)));
    time.dateTime = value;
    target.replaceChildren(time);
  }

  function showDetail(scene, cell) {
    const empty = !scene;
    byId('detail-body').hidden = empty;
    byId('detail-status').hidden = empty;
    byId('detail-link').hidden = empty;
    byId('no-selection').hidden = !empty;
    if (empty) return;
    setBadge(byId('detail-status'), cell.status);
    byId('detail-title').textContent = scene.title;
    byId('detail-format').textContent = scene.format;
    byId('detail-description').textContent = scene.detail;
    byId('detail-action').textContent = scene.action;
    byId('detail-reason').textContent = reasons.get(cell.reason);
    byId('detail-remaining').textContent = duration(cell.remaining_seconds);
    showTime('detail-start', cell.not_before);
    showTime('detail-end', cell.not_after);
  }

  function render() {
    const p = catalog.policies.get(policyId);
    byId('policy-note').textContent = `Alerta: ${p.warning_days} dias · Crítico: ${p.critical_days} dias.`;
    // Apenas a legenda do relógio usa o avanço. Estado, motivo e saldo vêm da amostra.
    const instant = new Date(catalog.base.getTime() + offset * dayMs);
    byId('clock-date').textContent = calendar.format(instant);
    byId('clock-date').dateTime = instant.toISOString();
    byId('clock-meta').textContent = `${hour.format(instant)} UTC · ${offsetLabel(offset)}`;

    const counts = new Map([...states.keys()].map(key => [key, 0]));
    let first = null;
    let matches = 0;
    for (const s of catalog.scenes.values()) {
      const cell = s.cells.get(offset).get(policyId);
      const row = rows.get(s.id);
      counts.set(cell.status, counts.get(cell.status) + 1);
      setBadge(row.badge, cell.status);
      row.li.hidden = filter !== 'all' && cell.status !== filter;
      if (!row.li.hidden) { first ??= s.id; matches++; }
    }
    counts.set('all', rows.size);
    for (const [key, view] of filters) {
      view.count.textContent = counts.get(key);
      view.control.setAttribute('aria-pressed', String(key === filter));
    }
    if (selected === null || rows.get(selected).li.hidden) selected = first;
    for (const [id, row] of rows) row.control.setAttribute('aria-pressed', String(id === selected));
    byId('match-count').textContent = `${matches} de ${rows.size}`;
    byId('empty').hidden = matches !== 0;
    const scene = catalog.scenes.get(selected);
    const cell = scene?.cells.get(offset).get(policyId);
    showDetail(scene, cell);
    const detail = scene ? `${scene.title}: ${states.get(cell.status)}. ${reasons.get(cell.reason)}.` : 'Nenhum cenário selecionado.';
    byId('announcement').textContent = `${p.label}, ${offsetLabel(offset)}. Cenários visíveis: ${matches} de ${rows.size}. ${detail}`;
  }

  async function load(fromRetry = false) {
    if (document.body.dataset.view !== 'console' || pending) return;
    const request = new AbortController();
    pending = request;
    byId('catalog-error').hidden = true;
    byId('loading').hidden = false;
    byId('announcement').textContent = 'Carregando o catálogo.';
    try {
      const response = await fetch('./catalogo.json', { signal: request.signal, mode: 'same-origin',
        credentials: 'omit', redirect: 'error', cache: 'no-store' });
      if (!response.ok) throw new CatalogError(response.status === 404
        ? 'O arquivo catalogo.json não foi encontrado.' : `A leitura do catálogo falhou (HTTP ${response.status}).`);
      const data = await response.json();
      if (request.signal.aborted) return;
      const next = readCatalog(data);
      check(next.policies.has(policyId));
      catalog = next;
    } catch (error) {
      if (request.signal.aborted) return;
      const message = error instanceof CatalogError ? error.message : error instanceof SyntaxError
        ? 'O arquivo do catálogo não contém JSON válido.' : 'Não foi possível acessar o arquivo catalogo.json.';
      byId('error-detail').textContent = `${message} Nenhum diagnóstico foi exibido.`;
      byId('loading').hidden = true;
      byId('catalog-error').hidden = false;
      byId('announcement').textContent = `Catálogo indisponível. ${byId('error-detail').textContent}`;
      if (fromRetry) byId('retry').focus();
      return;
    } finally {
      if (pending === request) pending = null;
    }
    buildControls();
    buildRows();
    render();
    byId('loading').hidden = true;
    byId('clock').hidden = false;
    byId('dashboard').hidden = false;
    if (fromRetry) byId('policy').focus();
  }

  function showView(consoleOpen) {
    document.body.dataset.view = consoleOpen ? 'console' : 'entrada';
    document.title = consoleOpen ? 'Certinel | Console de validade' : 'Certinel | Entrada do laboratório';
    byId('login-view').hidden = consoleOpen;
    byId('console-view').hidden = !consoleOpen;
    byId('skip-link').setAttribute('href', consoleOpen ? '#principal' : '#login-title');
    byId(consoleOpen ? 'page-title' : 'login-title').focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  function selectedProfile() {
    return form.querySelector('input[name="perfil-demo"]:checked')?.value;
  }

  function updateBadge() {
    const id = selectedProfile();
    const profile = profiles.get(id);
    if (!profile) return;
    byId('badge-stage').dataset.profile = id;
    byId('badge-name').textContent = profile.name;
    byId('badge-window').textContent = profile.window;
    byId('login-feedback').hidden = true;
  }

  function flip(back) {
    byId('badge-stage').dataset.face = back ? 'verso' : 'frente';
    byId('flip-badge').setAttribute('aria-pressed', String(back));
  }

  function storedProfile() {
    try {
      const saved = sessionStorage.getItem(entryKey);
      return profiles.has(saved) ? saved : null;
    } catch { return null; }
  }

  function enter(id, remember, restoring = false) {
    if (document.body.dataset.view !== 'entrada') return;
    const profile = profiles.get(id);
    if (!profile) {
      byId('login-feedback').hidden = false;
      return;
    }
    profile.radio.checked = true;
    byId('entry-note').hidden = true;
    if (remember && !restoring) {
      try { sessionStorage.setItem(entryKey, id); }
      catch { byId('entry-note').hidden = false; }
    }
    policyId = id;
    byId('active-demo-label').textContent = `Entrada: ${profile.name}`;
    showView(true);
    load();
  }

  function exitDemo() {
    pending?.abort();
    pending = null;
    try { sessionStorage.removeItem(entryKey); } catch { /* A aba pode não oferecer armazenamento. */ }
    catalog = null;
    selected = null;
    offset = 0;
    filter = 'all';
    rows.clear();
    filters.clear();
    for (const id of ['policy', 'offsets', 'filters', 'scenario-list', 'announcement']) {
      byId(id).replaceChildren();
    }
    for (const id of ['clock', 'dashboard', 'catalog-error', 'loading', 'entry-note', 'login-feedback']) {
      byId(id).hidden = true;
    }
    form.reset();
    flip(false);
    updateBadge();
    showView(false);
  }

  byId('policy').addEventListener('change', event => { policyId = event.target.value; render(); });
  byId('clear-filter').addEventListener('click', () => {
    filter = 'all';
    render();
    filters.get('all').control.focus();
  });
  byId('retry').addEventListener('click', () => load(true));
  byId('flip-badge').addEventListener('click', () => flip(byId('badge-stage').dataset.face !== 'verso'));
  byId('exit-demo').addEventListener('click', exitDemo);
  form.addEventListener('change', updateBadge);
  form.addEventListener('submit', event => {
    event.preventDefault();
    enter(selectedProfile(), byId('lembrar-aba').checked);
  });
  updateBadge();
  byId('login-submit').disabled = false;
  byId('flip-badge').disabled = false;
  const remembered = storedProfile();
  if (remembered) enter(remembered, true, true);
})();

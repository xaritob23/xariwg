'use strict';

/* global xar, garland */

const $ = (s, el) => (el || document).querySelector(s);
const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));

const ACCENTS = {
  indigo: '#6c8cff',
  emerald: '#34d399',
  berry: '#f472b6',
  amber: '#fbbf24',
};

const state = {
  view: 'connections',
  profiles: [],
  settings: { garland: true, sound: true, accent: 'indigo' },
  connectedId: null,
  connectedAt: null,
  connectedName: null,
  lastStatus: null,
  appInfo: null,
  regions: [],
  genResult: null,
};

/* ================= утилиты ================= */

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

let toastTimer = null;
function toast(msg, type) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast show' + (type ? ' ' + type : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = 'toast'; }, 4000);
}

function slug(name) {
  const base = String(name || 'tunnel')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base || 'tunnel';
}

function playTone(freq, dur) {
  if (!state.settings.sound) return;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    const ctx = new AC();
    const o = ctx.createOscillator();
    const g = ctx.createGain();
    o.type = 'sine';
    o.frequency.value = freq;
    o.connect(g);
    g.connect(ctx.destination);
    g.gain.setValueAtTime(0.1, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + dur);
    o.start();
    o.stop(ctx.currentTime + dur + 0.05);
    setTimeout(() => ctx.close(), (dur + 0.2) * 1000);
  } catch (e) { /* без звука */ }
}

function fmtUptime() {
  if (!state.connectedAt) return '';
  let s = Math.floor((Date.now() - state.connectedAt) / 1000);
  const h = Math.floor(s / 3600); s %= 3600;
  const m = Math.floor(s / 60); s %= 60;
  const pad = (n) => String(n).padStart(2, '0');
  return (h ? h + ':' : '') + pad(m) + ':' + pad(s);
}

/* ================= навигация ================= */

function switchView(name) {
  state.view = name;
  $$('.view').forEach((v) => v.classList.add('hidden'));
  $('#view-' + name).classList.remove('hidden');
  $$('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
}

/* ================= профили ================= */

async function refreshProfiles() {
  state.profiles = await xar.invoke('profiles:list');
  renderProfiles();
}

function renderProfiles() {
  const grid = $('#profiles');
  grid.innerHTML = '';
  $('#empty-state').classList.toggle('hidden', state.profiles.length > 0);
  for (const p of state.profiles) grid.appendChild(buildProfileCard(p));
}

function buildProfileCard(p) {
  const connected = state.connectedId === p.id;
  const el = document.createElement('article');
  el.className = 'profile-card' + (connected ? ' connected' : '');

  const endpoint = extractEndpoint(p.conf);
  el.innerHTML =
    '<div class="pc-top">' +
      '<span class="dot"></span>' +
      '<h3 title="' + esc(p.name) + '">' + esc(p.name) + '</h3>' +
      '<span class="chip">' + esc(p.region || 'wireguard') + '</span>' +
    '</div>' +
    '<div class="pc-endpoint" title="' + esc(endpoint || '—') + '">' + esc(endpoint || 'endpoint не задан') + '</div>' +
    '<div class="pc-actions">' +
      '<button class="btn small grow ' + (connected ? 'danger' : 'primary') + '" data-act="toggle">' +
        (connected ? 'Отключить' : 'Подключить') +
      '</button>' +
      '<button class="btn small ghost" data-act="diag">Диагностика</button>' +
      '<button class="btn small ghost" data-act="dl" title="Сохранить .conf на диск">.conf</button>' +
      '<button class="btn small ghost danger-ghost" data-act="del">Удалить</button>' +
    '</div>';

  el.querySelector('[data-act="toggle"]').addEventListener('click', (e) => toggleProfile(p, e.currentTarget));
  el.querySelector('[data-act="diag"]').addEventListener('click', () => runDiagnostics(p));
  el.querySelector('[data-act="dl"]').addEventListener('click', () => downloadConf(p));
  el.querySelector('[data-act="del"]').addEventListener('click', () => deleteProfile(p));
  return el;
}

function extractEndpoint(conf) {
  const m = String(conf || '').match(/^\s*Endpoint\s*=\s*(.+)$/im);
  return m ? m[1].trim() : '';
}

async function toggleProfile(p, btn) {
  btn.disabled = true;
  try {
    if (state.connectedId === p.id) {
      btn.textContent = '…';
      const r = await xar.invoke('conn:disconnect', { profileId: p.id });
      state.connectedId = null;
      state.connectedAt = null;
      state.lastStatus = null;
      hideDiag();
      updateConnBar();
      playTone(392, 0.25);
      toast(r.ok ? r.message : r.message || 'Ошибка отключения', r.ok ? 'ok' : 'err');
      return;
    }
    btn.textContent = 'Проверка…';
    let offProgress = null;
    if (xar.onProgress) {
      offProgress = xar.onProgress((data) => {
        if (data && data.step === 'handshake') btn.textContent = 'Ожидание рукопожатия…';
      });
    }
    const r = await xar.invoke('conn:connect', { profileId: p.id });
    if (offProgress) offProgress();
    if (r.ok) {
      state.connectedId = p.id;
      state.connectedName = p.name;
      state.connectedAt = Date.now();
      state.lastStatus = null;
      hideDiag();
      updateConnBar();
      playTone(880, 0.3);
      toast('Подключено: ' + p.name, 'ok');
    } else {
      showDiag(r);
      playTone(196, 0.3);
    }
  } finally {
    renderProfiles();
  }
}

async function deleteProfile(p) {
  if (!confirm('Удалить профиль «' + p.name + '»?' + (state.connectedId === p.id ? '\nСначала будет выполнено отключение.' : ''))) return;
  const r = await xar.invoke('profiles:delete', { profileId: p.id });
  if (state.connectedId === p.id) {
    state.connectedId = null;
    state.connectedAt = null;
    updateConnBar();
  }
  toast(r.message || 'Профиль удалён', r.ok ? 'ok' : 'err');
  await refreshProfiles();
}

async function importProfile() {
  const r = await xar.invoke('profiles:import');
  if (r.canceled) return;
  if (r.ok) {
    toast('Импортирован: ' + r.profile.name, 'ok');
    await refreshProfiles();
  } else {
    showDiag(r);
  }
}

async function downloadConf(p) {
  const r = await xar.invoke('conf:save', {
    suggestName: slug(p.name) + '.conf',
    conf: p.conf,
  });
  if (r.canceled) return;
  if (r.ok) toast('Сохранено: ' + r.path, 'ok');
  else toast(r.message || 'Не удалось сохранить', 'err');
}

/* ================= статус-бар ================= */

function updateConnBar() {
  const bar = $('#conn-bar');
  const chip = $('#conn-chip');
  const chipText = $('#conn-chip-text');

  if (!state.connectedId) {
    bar.classList.add('hidden');
    chip.classList.remove('on');
    chipText.textContent = 'Не подключено';
    return;
  }
  chip.classList.add('on');
  chipText.textContent = state.connectedName || 'Подключено';

  const s = state.lastStatus;
  const elapsed = fmtUptime();
  const rx = s && s.transfer ? s.transfer.rx : '—';
  const tx = s && s.transfer ? s.transfer.tx : '—';
  const hand = s && s.handshake ? s.handshake : 'ожидание…';
  const waiting = !(s && s.handshake) && state.connectedAt && Date.now() - state.connectedAt > 60000;

  bar.classList.remove('hidden');
  bar.classList.toggle('warn', !!waiting);
  bar.innerHTML =
    '<div class="cb-item"><b>Профиль</b><span>' + esc(state.connectedName) + '</span></div>' +
    '<div class="cb-item"><b>Уптайм</b><span>' + esc(elapsed) + '</span></div>' +
    '<div class="cb-item"><b>Получено</b><span>' + esc(rx) + '</span></div>' +
    '<div class="cb-item"><b>Отправлено</b><span>' + esc(tx) + '</span></div>' +
    '<div class="cb-item"><b>Рукопожатие</b><span>' + esc(hand) + '</span></div>' +
    (waiting
      ? '<div class="cb-item" style="flex:1"><b>Внимание</b><span>рукопожатие не установлено ~1 мин — возможно, сервер выключен или трафик блокируется (коды 03 / 15)</span></div>'
      : '');
}

async function pollStatus() {
  if (!state.connectedId) {
    updateConnBar();
    return;
  }
  try {
    const r = await xar.invoke('conn:status', { profileId: state.connectedId });
    if (!r.ok || !r.connected) {
      // туннель исчез
      state.connectedId = null;
      state.connectedAt = null;
      state.lastStatus = null;
      updateConnBar();
      renderProfiles();
      toast('Туннель был закрыт', 'err');
      return;
    }
    state.lastStatus = r;
    updateConnBar();
  } catch (e) { /* ignore */ }
}

/* ================= диагностика ================= */

function showDiag(r) {
  const card = $('#diag-card');
  const ok = !!r.ok;
  card.classList.remove('hidden');
  card.classList.toggle('ok', ok);
  card.classList.toggle('fail', !ok);

  const checks = (r.report || []).map((c) => {
    const cls = c.ok ? 'ok' : c.blocking ? 'fail' : 'warn';
    const ic = c.ok ? '✓' : c.blocking ? '✕' : '!';
    return (
      '<div class="check ' + cls + '">' +
        '<span class="check-ic">' + ic + '</span>' +
        '<div>' +
          '<div class="check-name">' + esc(c.name) + '</div>' +
          '<div class="check-det">' + esc(c.details || '') + '</div>' +
        '</div>' +
        (c.code ? '<span class="code-badge">' + esc(c.code) + '</span>' : '') +
      '</div>'
    );
  }).join('');

  card.innerHTML =
    '<div class="diag-head">' +
      '<div>' +
        '<h3><span class="ic">' + (ok ? '✓' : '✕') + '</span>' + esc(r.title || (ok ? 'Проблем не обнаружено' : 'Ошибка подключения')) + '</h3>' +
        '<p class="diag-msg">' + esc(r.message || '') + '</p>' +
        (r.extra ? '<div class="diag-extra">' + esc(r.extra) + '</div>' : '') +
      '</div>' +
      '<div class="diag-code">' +
        '<span class="diag-code-label">Код ошибки</span>' +
        '<span class="diag-code-num">' + esc(r.code || '00') + '</span>' +
      '</div>' +
    '</div>' +
    (checks ? '<div class="checks">' + checks + '</div>' : '') +
    '<div class="diag-actions">' +
      (!ok && r.code === '12' ? '<button class="btn" id="diag-admin">Запустить от администратора</button>' : '') +
      (!ok ? '<button class="btn ghost" id="diag-retry">Повторить проверку</button>' : '') +
      '<button class="btn ghost" id="diag-cleanup">Очистка туннелей XarWG</button>' +
      '<button class="btn ghost" id="diag-close">Скрыть</button>' +
    '</div>';

  const close = $('#diag-close', card);
  if (close) close.addEventListener('click', hideDiag);
  const admin = $('#diag-admin', card);
  if (admin) {
    admin.addEventListener('click', async () => {
      const r2 = await xar.invoke('app:relaunchAdmin');
      if (r2.ok) toast(r2.message, 'ok');
    });
  }
  const retry = $('#diag-retry', card);
  if (retry) {
    retry.addEventListener('click', async () => {
      const last = state.lastDiagProfile;
      if (last) await runDiagnostics(last);
    });
  }
  const cleanup = $('#diag-cleanup', card);
  if (cleanup) {
    cleanup.addEventListener('click', async () => {
      cleanup.disabled = true;
      cleanup.textContent = 'Убираем…';
      try {
        const r2 = await xar.invoke('tunnels:cleanup');
        if (r2 && r2.ok) {
          const n = (r2.removed || []).length;
          toast(n ? 'Убрано туннелей XarWG: ' + n : 'Туннелей XarWG для удаления не найдено', n ? 'ok' : 'info');
          if (state.lastDiagProfile) runDiagnostics(state.lastDiagProfile);
        } else {
          toast('Не удалось получить список туннелей: ' + String((r2 && r2.raw) || 'неизвестно').slice(0, 200), 'fail');
        }
      } finally {
        cleanup.disabled = false;
        cleanup.textContent = 'Очистка туннелей XarWG';
      }
    });
  }
  card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function hideDiag() {
  $('#diag-card').classList.add('hidden');
}

async function runDiagnostics(p) {
  state.lastDiagProfile = p;
  const r = await xar.invoke('diagnostics:run', { profileId: p.id });
  showDiag(r);
}

/* ================= генератор ================= */

async function initGenerator() {
  state.regions = await xar.invoke('generator:regions');
  const sel = $('#g-region');
  sel.innerHTML = state.regions
    .map((r) => '<option value="' + esc(r.id) + '">' + esc(r.label) + '</option>')
    .join('');

  sel.addEventListener('change', () => {
    const region = state.regions.find((r) => r.id === sel.value) || {};
    const dns = $('#g-dns');
    if (dns && !dns.value.trim()) dns.value = (region.dns || []).join(', ');
    const ep = $('#g-endpoint');
    if (ep && !ep.value.trim()) ep.placeholder = region.example || 'vpn.example.com:51820';
  });

  $$('input[name="g-mode"]').forEach((radio) => {
    radio.addEventListener('change', () => {
      const splitOn = document.querySelector('input[name="g-mode"]:checked').value === 'split';
      $('#split-field').classList.toggle('hidden', !splitOn);
    });
  });

  $$('.chip-btn').forEach((b) => {
    b.addEventListener('click', () => {
      const ta = $('#g-allowed');
      const add = b.dataset.add;
      const cur = ta.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      for (const item of add.split(',').map((s) => s.trim())) {
        if (!cur.includes(item)) cur.push(item);
      }
      ta.value = cur.join('\n');
    });
  });

  $('#btn-genkey').addEventListener('click', async () => {
    $('#btn-genkey').disabled = true;
    const r = await xar.invoke('keys:generate');
    $('#btn-genkey').disabled = false;
    if (r.ok) {
      $('#g-priv').value = r.pair.privateKey;
      clearFieldErr('privateKey');
      toast('Закрытый ключ сгенерирован', 'ok');
    } else {
      toast(r.message || 'Не удалось сгенерировать ключ', 'err');
    }
  });

  $('#btn-import-key').addEventListener('click', () => $('#file-import-key').click());
  $('#file-import-key').addEventListener('change', async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const text = await f.text();
    const r = await xar.invoke('keys:extract', { text });
    if (r.ok) {
      if (r.data.privateKey) $('#g-priv').value = r.data.privateKey;
      if (r.data.publicKey) $('#g-pub').value = r.data.publicKey;
      if (r.data.endpoint) $('#g-endpoint').value = r.data.endpoint;
      if (r.data.dns) $('#g-dns').value = r.data.dns;
      if (r.data.address) $('#g-address').value = r.data.address;
      if (r.data.mtu) $('#g-mtu').value = r.data.mtu;
      if (r.data.keepalive) $('#g-keepalive').value = r.data.keepalive;
      toast('Данные извлечены из ' + f.name, 'ok');
    } else {
      toast(r.message || 'Не удалось разобрать файл', 'err');
    }
    e.target.value = '';
  });

  $('#btn-generate').addEventListener('click', generateConf);
  $('#btn-save-profile').addEventListener('click', saveGenerated);
  $('#btn-download').addEventListener('click', downloadGenerated);
  $('#btn-warp').addEventListener('click', warpGenerate);
  $('#btn-copy').addEventListener('click', () => {
    const conf = state.genResult && state.genResult.conf;
    if (!conf) return;
    navigator.clipboard.writeText(conf).then(() => toast('Скопировано в буфер обмена', 'ok'));
  });
}

async function warpGenerate() {
  const btn = $('#btn-warp');
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Регистрируем устройство…';
  try {
    const r = await xar.invoke('warp:generate');
    if (r.ok) {
      // заполняем форму полученными данными (их можно дальше править)
      $('#g-name').value = r.name;
      $('#g-region').value = 'custom';
      $('#g-endpoint').value = r.endpoint;
      $('#g-pub').value = r.publicKey;
      $('#g-priv').value = r.privateKey;
      $('#g-mtu').value = '1280';
      $('#g-keepalive').value = '25';
      $('#g-dns').value = r.dns;
      $('#g-address').value = r.address;
      const allRadio = document.querySelector('input[name="g-mode"][value="all"]');
      if (allRadio) allRadio.checked = true;
      $('#split-field').classList.add('hidden');
      $('#gen-errors').classList.add('hidden');

      state.genResult = { ok: true, conf: r.conf, errors: [] };
      renderPreview(r.conf);
      $('#btn-save-profile').disabled = false;
      $('#btn-download').disabled = false;

      // сразу сохраняем как профиль — пользователю больше не нужно ничего вводить
      const sp = await xar.invoke('profiles:save', {
        name: r.name,
        conf: r.conf,
        region: 'WARP',
      });
      if (sp.ok) {
        await refreshProfiles();
        toast('WARP-профиль создан: ' + r.name + ' — можно подключаться', 'ok');
        playTone(880, 0.25);
      } else {
        toast('Конфиг получен, но профиль не сохранился: ' + (sp.message || ''), 'err');
      }
    } else {
      showDiag(r);
      playTone(196, 0.3);
    }
  } catch (e) {
    toast('Ошибка: ' + e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

function collectGenPayload() {
  const mode = document.querySelector('input[name="g-mode"]:checked').value;
  return {
    name: $('#g-name').value,
    regionId: $('#g-region').value,
    endpoint: $('#g-endpoint').value,
    publicKey: $('#g-pub').value,
    privateKey: $('#g-priv').value,
    splitTunnel: mode === 'split',
    allowedIps: $('#g-allowed').value,
    mtu: $('#g-mtu').value,
    keepalive: $('#g-keepalive').value,
    dns: $('#g-dns').value,
    address: $('#g-address').value,
    postUp: $('#g-postup').value,
    postDown: $('#g-postdown').value,
    fwmark: $('#g-fwmark').value,
    table: $('#g-table').value,
    noInstall: $('#g-noinstall').checked,
    replaceDefaultRoute: $('#g-replace').checked,
  };
}

function setFieldErr(field, msg) {
  const err = document.querySelector('[data-err="' + field + '"]');
  const fieldWrap = err && err.closest('.field');
  if (err) err.textContent = msg || '';
  if (fieldWrap) fieldWrap.classList.toggle('has-err', !!msg);
}
function clearFieldErr(field) { setFieldErr(field, ''); }

async function generateConf() {
  $$('.field-err').forEach((e) => { e.textContent = ''; });
  $$('.field.has-err').forEach((f) => f.classList.remove('has-err'));

  const payload = collectGenPayload();
  const r = await xar.invoke('generator:make', payload);

  if (!r.ok) {
    const box = $('#gen-errors');
    box.classList.remove('hidden');
    box.innerHTML = r.errors
      .map((e) => '<div><b>' + esc(e.field) + ':</b> ' + esc(e.message) + '</div>')
      .join('');
    for (const e of r.errors) setFieldErr(e.field, e.message);
    return;
  }

  $('#gen-errors').classList.add('hidden');
  state.genResult = r;
  renderPreview(r.conf);
  $('#btn-save-profile').disabled = false;
  $('#btn-download').disabled = false;
  toast('Конфиг сгенерирован', 'ok');
}

function renderPreview(conf) {
  const pre = $('#conf-preview');
  pre.innerHTML = conf
    .split('\n')
    .map((line) => {
      const t = esc(line);
      if (/^#/.test(line)) return '<span class="ln-comment">' + t + '</span>';
      if (/^\[/.test(line)) return '<span class="ln-sec">' + t + '</span>';
      const m = line.match(/^(\s*)([A-Za-z]+)\s*=\s*(.*)$/);
      if (m) return m[1] + '<span class="ln-sec">' + esc(m[2]) + '</span>' + ' = ' + esc(m[3]);
      return t;
    })
    .join('\n');
}

async function saveGenerated() {
  if (!state.genResult) return;
  const p = collectGenPayload();
  const r = await xar.invoke('profiles:save', {
    name: p.name,
    conf: state.genResult.conf,
    region: state.regions.find((x) => x.id === p.regionId)?.label.split(' — ')[0] || 'wireguard',
  });
  if (r.ok) {
    toast('Профиль «' + p.name + '» сохранён', 'ok');
    switchView('connections');
    await refreshProfiles();
  } else {
    toast(r.message || 'Не удалось сохранить профиль', 'err');
  }
}

async function downloadGenerated() {
  if (!state.genResult) return;
  const p = collectGenPayload();
  const r = await xar.invoke('conf:save', {
    suggestName: slug(p.name) + '.conf',
    conf: state.genResult.conf,
  });
  if (r.canceled) return;
  if (r.ok) toast('Сохранено: ' + r.path, 'ok');
  else toast(r.message || 'Не удалось сохранить', 'err');
}

/* ================= настройки ================= */

function applyAccent(name) {
  const c = ACCENTS[name] || ACCENTS.indigo;
  document.documentElement.style.setProperty('--accent', c);
  $$('.swatch').forEach((s) => s.classList.toggle('active', s.dataset.accent === name));
}

async function applySettings() {
  const s = state.settings;
  $('#set-garland').checked = !!s.garland;
  $('#set-sound').checked = !!s.sound;
  applyAccent(s.accent || 'indigo');
  if (window.garland) window.garland.setEnabled(!!s.garland);
}

function bindSettings() {
  $('#set-garland').addEventListener('change', async (e) => {
    state.settings.garland = e.target.checked;
    window.garland.setEnabled(e.target.checked);
    const s = await xar.invoke('settings:set', { garland: e.target.checked });
    state.settings = s;
    toast(e.target.checked ? 'Гирлянда включена ✨' : 'Гирлянда выключена', 'ok');
  });

  $('#set-sound').addEventListener('change', async (e) => {
    state.settings.sound = e.target.checked;
    state.settings = await xar.invoke('settings:set', { sound: e.target.checked });
    if (e.target.checked) playTone(660, 0.15);
  });

  $$('.swatch').forEach((s) => {
    s.addEventListener('click', async () => {
      const name = s.dataset.accent;
      state.settings.accent = name;
      applyAccent(name);
      state.settings = await xar.invoke('settings:set', { accent: name });
    });
  });

  $('#btn-admin').addEventListener('click', async () => {
    const r = await xar.invoke('app:relaunchAdmin');
    if (r.ok) toast(r.message, 'ok');
    else toast(r.message || 'Ошибка', 'err');
  });

  $('#link-docs').addEventListener('click', (e) => {
    e.preventDefault();
    xar.invoke('shell:open', 'https://github.com/xaritob23/xariwg/blob/main/docs/BUILD_WINDOWS.md');
  });
  $('#link-wg').addEventListener('click', (e) => {
    e.preventDefault();
    xar.invoke('shell:open', 'https://www.wireguard.com');
  });
}

/* ================= старт ================= */

async function init() {
  state.appInfo = await xar.invoke('app:info');
  $('#ver').textContent = 'v' + state.appInfo.version;
  let about =
    'XarWG v' + state.appInfo.version + ' (' + state.appInfo.channelName + ') · Electron ' + state.appInfo.electron;
  if (state.appInfo.userData) {
    about += '<br><span style="font-family:var(--mono);font-size:11px;opacity:.75">данные: ' + esc(state.appInfo.userData) + (state.appInfo.dataInTemp ? ' ⚠ (временный каталог — нет APPDATA)' : '') + '</span>';
  }
  $('#about-ver').innerHTML = about;

  state.settings = await xar.invoke('settings:get');
  applySettings();
  bindSettings();
  initGenerator();

  // навигация
  $$('.nav-btn').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
  $('#btn-new-gen').addEventListener('click', () => switchView('generator'));
  $('#btn-empty-gen').addEventListener('click', () => switchView('generator'));
  $('#btn-import').addEventListener('click', importProfile);
  $('#btn-empty-import').addEventListener('click', importProfile);

  await refreshProfiles();

  // восстановить подключение, если туннель уже активен
  try {
    const cur = await xar.invoke('conn:current');
    if (cur.ok && cur.tunnel) {
      const p = state.profiles.find((x) => slug(x.name) === cur.tunnel);
      if (p) {
        state.connectedId = p.id;
        state.connectedName = p.name;
        state.connectedAt = Date.now();
      }
    }
  } catch (e) { /* ignore */ }

  updateConnBar();
  renderProfiles();
  setInterval(pollStatus, 5000);
}

document.addEventListener('DOMContentLoaded', init);

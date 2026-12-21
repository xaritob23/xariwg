'use strict';

/**
 * Управление WireGuard через wireguard.exe (официальный клиент для Windows).
 *
 * ВАЖНО — что реально есть в CLI wireguard.exe (проверено по исходникам
 * WireGuard/wireguard-windows v0.5.3 и v1.x):
 *
 *   wireguard.exe /installtunnelservice <путь-к-конфигу>
 *   wireguard.exe /uninstalltunnelservice <имя-туннеля>
 *   wireguard.exe /dumplog [/tail]
 *
 * Команд `wireguard status` и `wireguard /tunnel <имя> status` НЕ СУЩЕСТВУЕТ
 * (они роняют usage() и exit 1). Статус туннелей определяется так:
 *   - сервисы Windows: WireGuardTunnel$<имя-туннеля> (через CIM/PowerShell);
 *   - журнал (ring logger) через /dumplog — в нём строки вида
 *     «2026-01-01 12:00:00.000000:  TUN [имя] …Received handshake response».
 *
 * Имя туннеля = имя файла конфига без «.conf». Допустимые символы:
 *   [a-zA-Z0-9_=+.-], длина 1..32. Имена Windows-сервисов регистронезависимы,
 * поэтому XarWG всегда ставит туннели с префиксом «XarWG-» — иначе возможен
 * конфликт с туннелями сторонних клиентов (AmneziaWG, официальный клиент и т.п.).
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const XAR_PREFIX = 'XarWG-';
const SVC_PREFIX = 'WireGuardTunnel$';
const NAME_RE = /^[a-zA-Z0-9_=+.-]{1,32}$/;

function wireguardCandidates() {
  const pf = process.env['PROGRAMFILES'] || 'C:\\Program Files';
  const pf86 = process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
  return [
    path.join(pf, 'WireGuard', 'wireguard.exe'),
    path.join(pf86, 'WireGuard', 'wireguard.exe'),
  ];
}

/** Путь к wireguard.exe (или 'wireguard.exe' — поиск через PATH). */
function findWireguard() {
  for (const c of wireguardCandidates()) {
    if (fs.existsSync(c)) return c;
  }
  return 'wireguard.exe';
}

function wireguardExists() {
  for (const c of wireguardCandidates()) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function run(wg, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(
      wg,
      args,
      { timeout: timeoutMs || 20000, windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        const out = String(stdout || '');
        const errOut = String(stderr || '');
        resolve({
          ok: !err,
          timeout: err && /timeout/i.test(String(err.message || '')),
          stdout: out,
          stderr: errOut,
          error: err ? String(err.message || err.code || '') : '',
        });
      }
    );
  });
}

function runPowerShell(script, timeoutMs) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      { timeout: timeoutMs || 20000, windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
          error: err ? String(err.message || err.code || '') : '',
        });
      }
    );
  });
}

/** Мини-транслит кириллицы (для разных имён профилей — разные туннели). */
const TRANS = {
  а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z',
  и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r',
  с: 's', т: 't', у: 'u', ф: 'f', х: 'kh', ц: 'ts', ч: 'ch', ш: 'sh',
  щ: 'sch', ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya',
};

/**
 * Имя туннеля XarWG для профиля: «XarWG-<slug>».
 * Префикс исключает конфликт с туннелями сторонних клиентов
 * (имена сервисов Windows регистронезависимы).
 */
function xarTunnelName(profileName) {
  let base = String(profileName || 'tunnel')
    .toLowerCase()
    .split('')
    .map((ch) => (TRANS[ch] !== undefined ? TRANS[ch] : ch))
    .join('')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!base) base = 'tunnel';
  const maxLen = 32 - XAR_PREFIX.length;
  if (base.length > maxLen) base = base.slice(0, maxLen).replace(/-+$/, '');
  const name = XAR_PREFIX + base;
  return NAME_RE.test(name) ? name : XAR_PREFIX + 'tunnel';
}

/**
 * Список ВСЕХ установленных туннелей WireGuard (любых клиентов):
 * перечисляем сервисы WireGuardTunnel$* через CIM (не зависит от языка Windows).
 * Возврат: { ok, tunnels: [{ name, state }], raw } — name без префикса WireGuardTunnel$.
 */
async function listTunnels() {
  const script =
    "(Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'WireGuardTunnel$*' } | " +
    "ForEach-Object { $_.Name + '|' + $_.State }) -join ','";

  const r = await runPowerShell(script, 20000);
  if (!r.ok) {
    return { ok: false, tunnels: [], raw: r.stderr + ' ' + r.error };
  }
  const tunnels = [];
  for (const part of r.stdout.split(',')) {
    const i = part.lastIndexOf('|');
    if (i < 0) continue;
    const svc = part.slice(0, i).trim();
    const state = part.slice(i + 1).trim().toLowerCase();
    if (svc.indexOf(SVC_PREFIX) !== 0) continue;
    tunnels.push({ name: svc.slice(SVC_PREFIX.length), state, running: /running|работает/.test(state) });
  }
  return { ok: true, tunnels, raw: r.stdout };
}

/** Текущий активный (работающий) туннель любого клиента — имя или null. */
async function currentTunnel() {
  const r = await listTunnels();
  if (!r.ok) return null;
  const live = r.tunnels.find((t) => t.running);
  return live ? live.name : null;
}

/** Установка (подключение) туннеля из конфига. */
async function installTunnel(wg, name, confText) {
  const store = require('./store');
  const dir = store.tunnelsDir();
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name + '.conf');
  fs.writeFileSync(file, confText, 'utf8');
  const r = await run(wg || findWireguard(), ['/installtunnelservice', file], 30000);
  return {
    ok: r.ok,
    stderr: r.stderr,
    stdout: r.stdout,
    error: r.error,
    file,
  };
}

/** Отключение (удаление) туннеля. */
async function uninstallTunnel(wg, name) {
  const r = await run(wg || findWireguard(), ['/uninstalltunnelservice', name], 30000);
  return { ok: r.ok, stderr: r.stderr, stdout: r.stdout, error: r.error };
}

/**
 * Содержимое журнала WireGuard (ring logger). Строки:
 *   «2026-01-01 12:00:00.000000:  TUN [Имя] сообщение»
 */
async function dumpLog(wg) {
  return run(wg || findWireguard(), ['/dumplog'], 20000);
}

/**
 * Разбирает строки /dumplog в [{ ts (мс), text }].
 * ВНИМАНИЕ: метки времени в журнале — в ЛОКАЛЬНОМ часовом поясе машины,
 * поэтому разбираем компонентами (new Date(...)), а не через Date.parse('...Z').
 */
function parseLogLines(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\.(\d+):\s?(.*)$/);
    if (!m) continue;
    const d = new Date(
      Number(m[1].slice(0, 4)),
      Number(m[1].slice(5, 7)) - 1,
      Number(m[1].slice(8, 10)),
      Number(m[2].slice(0, 2)),
      Number(m[2].slice(3, 5)),
      Number(m[2].slice(6, 8))
    );
    if (Number.isNaN(d.getTime())) continue;
    const ts = d.getTime() + Math.round(Number(String(m[3]).padEnd(6, '0')) / 1000);
    out.push({ ts, text: m[4] });
  }
  return out;
}

/**
 * Статус конкретного туннеля.
 *   ok        — сервис туннеля установлен;
 *   connected — сервис работает;
 *   handshake — время последнего успешного рукопожатия (мс, из /dumplog) или null.
 * endpointIP — IP сервера из конфига: строки драйвера в журнале могут не
 * содержать префикс [имя], поэтому совпадение — по имени ИЛИ по endpoint.
 */
async function tunnelStatus(wg, name, endpointIP) {
  const base = {
    ok: false,
    connected: false,
    handshake: null,
    transfer: null,
    listeningPort: null,
    raw: '',
  };
  const list = await listTunnels();
  if (!list.ok) {
    base.raw = list.raw;
    return base;
  }
  const t = list.tunnels.find((x) => x.name.toLowerCase() === String(name).toLowerCase());
  if (!t) {
    base.raw = 'туннель не найден среди установленных: ' + list.tunnels.map((x) => x.name).join(', ');
    return base;
  }
  base.ok = true;
  base.connected = t.running;
  const d = await dumpLog(wg);
  base.raw = String(d.stdout || d.stderr || '');
  const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pat = endpointIP
    ? new RegExp('\\[' + esc(name) + '\\]|' + esc(endpointIP), 'i')
    : new RegExp('\\[' + esc(name) + '\\]', 'i');
  let best = null;
  for (const l of parseLogLines(d.stdout)) {
    if (!pat.test(l.text)) continue;
    if (/handshake/i.test(l.text) && /received|occurred|успешно/i.test(l.text)) {
      if (!best || l.ts > best) best = l.ts;
    }
  }
  base.handshake = best;
  return base;
}

/**
 * Ждёт реального WG-рукопожатия в созданном туннеле (честная проверка —
 * в отличие от TCP-зона, который WireGuard по UDP не видит).
 * sinceMs — время, ранее которого рукопожатия не считаются (чтобы не принять
 * старое рукопожатие того же имени за новое); endpointIP — IP сервера из конфига.
 */
async function waitForHandshake(wgPath, name, timeoutMs, intervalMs, sinceMs, endpointIP) {
  const started = Date.now();
  const timeout = timeoutMs || 75000;
  const interval = intervalMs || 5000;
  const since = sinceMs || 0;
  let last = null;
  let missingSince = 0;
  for (;;) {
    const st = await tunnelStatus(wgPath, name, endpointIP);
    last = st;
    if (st.ok && st.handshake && st.handshake >= since) {
      return { ok: true, reason: 'ok', waitedMs: Date.now() - started, status: st };
    }
    if (!st.ok) {
      // сервис мог появиться с задержкой — терпим до 30 с, потом бросаем
      if (!missingSince) missingSince = Date.now();
      else if (Date.now() - missingSince > 30000) {
        return { ok: false, reason: 'status', waitedMs: Date.now() - started, status: st };
      }
    } else {
      missingSince = 0;
    }
    if (Date.now() - started >= timeout) {
      return { ok: false, reason: 'timeout', waitedMs: Date.now() - started, status: st };
    }
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
}

/**
 * Убирает туннели, установленные XarWG:
 *  - все с префиксом «XarWG-» (текущая схема именования);
 *  - «legacy»-имена без префикса — по именам legacyNames (slug'и сохранённых
 *    профилей), если они совпадают с установленным туннелем: это остатки
 *    старых сборок, которые мешают AmneziaWG и другим клиентам.
 */
async function removeXarWGtunnels(wg, legacyNames) {
  const list = await listTunnels();
  if (!list.ok) return { ok: false, removed: [], failed: [], raw: list.raw };
  const legacy = new Set((legacyNames || []).map((n) => String(n).toLowerCase()));
  const targets = list.tunnels.filter(
    (t) => t.name.indexOf(XAR_PREFIX) === 0 || legacy.has(t.name.toLowerCase())
  );
  const removed = [];
  const failed = [];
  for (const t of targets) {
    const r = await uninstallTunnel(wg, t.name);
    const gone = /not|не существует|does not exist/i.test(String(r.stderr || '')) || r.ok;
    if (r.ok || gone) removed.push(t.name);
    else failed.push({ name: t.name, error: String(r.stderr || r.error || '').slice(0, 200) });
  }
  return { ok: true, removed, failed, raw: list.raw };
}

/**
 * Классификация ошибки установки туннеля в код диагностики XarWG.
 */
function classifyInstallError(r) {
  const t = ((r.stderr || '') + (r.stdout || '') + (r.error || '')).toLowerCase();
  if (/access is denied|отказ в доступе|elevation/.test(t)) return '12';
  if (/already exists|already in use/.test(t)) return '07';
  if (/not found|не найден|no such file/.test(t)) {
    if (/wireguard|wg\.exe/.test(t)) return '06';
    return '13';
  }
  if (/wintun|wintun\\.dll|device not found|не удалось создать/.test(t)) return '05';
  if (/invalid|parse|syntax|формат|invalid syntax/.test(t)) return '04';
  if (/ip conflict|address already assigned|conflict/.test(t)) return '10';
  return '05';
}

module.exports = {
  findWireguard,
  wireguardExists,
  run,
  runPowerShell,
  xarTunnelName,
  currentTunnel,
  listTunnels,
  installTunnel,
  uninstallTunnel,
  dumpLog,
  parseLogLines,
  tunnelStatus,
  waitForHandshake,
  removeXarWGtunnels,
  classifyInstallError,
};

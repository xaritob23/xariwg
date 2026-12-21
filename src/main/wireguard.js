'use strict';

/**
 * Управление WireGuard через wireguard.exe (официальный клиент для Windows).
 *
 *   wireguard.exe /installtunnelservice <путь-к-конфигу>
 *   wireguard.exe /uninstalltunnelservice <имя-туннеля>
 *   wireguard.exe /tunnel <имя-туннеля> status
 *   wireguard.exe status
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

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

/** Текущий активный туннель (или null). */
async function currentTunnel(wg) {
  const r = await run(wg || findWireguard(), ['status'], 8000);
  if (!r.ok) return null;
  const m = r.stdout.match(/^interface:\s*(\S+)/m);
  return m ? m[1] : null;
}

/** Список активных туннелей. */
async function listTunnels(wg) {
  const r = await run(wg || findWireguard(), ['status'], 8000);
  const names = [];
  for (const line of r.stdout.split(/\r?\n/)) {
    const m = line.match(/^interface:\s*(\S+)/);
    if (m) names.push(m[1]);
  }
  return { ok: r.ok, names, raw: r.stdout + r.stderr };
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

/** Отключение туннеля. */
async function uninstallTunnel(wg, name) {
  const r = await run(wg || findWireguard(), ['/uninstalltunnelservice', name], 30000);
  return { ok: r.ok, stderr: r.stderr, stdout: r.stdout, error: r.error };
}

/** Статус конкретного туннеля. */
async function tunnelStatus(wg, name) {
  const r = await run(wg || findWireguard(), ['/tunnel', name, 'status'], 15000);
  const base = {
    ok: r.ok,
    connected: false,
    handshake: null,
    transfer: null,
    listeningPort: null,
    raw: '',
  };
  if (!r.ok) {
    base.raw = r.stderr + r.stdout;
    return base;
  }
  const s = r.stdout;
  base.connected = /listening port:\s*\d+/.test(s);
  const mHand = s.match(/latest handshake:\s*(.+)/);
  if (mHand) base.handshake = mHand[1].trim();
  const mTr = s.match(/transfer:\s*([\d.]+\s*\w+)\s*received,\s*([\d.]+\s*\w+)\s*sent/);
  if (mTr) base.transfer = { rx: mTr[1].trim(), tx: mTr[2].trim() };
  const mPort = s.match(/listening port:\s*(\d+)/);
  if (mPort) base.listeningPort = mPort[1];
  base.raw = s;
  return base;
}

/**
 * Ждёт реального WG-рукопожатия в созданном туннеле.
 * Это честная проверка «подключилось или нет» (в отличие от TCP-зона).
 */
async function waitForHandshake(wgPath, name, timeoutMs, intervalMs) {
  const started = Date.now();
  const timeout = timeoutMs || 75000;
  const interval = intervalMs || 5000;
  for (;;) {
    const st = await tunnelStatus(wgPath, name);
    if (!st.ok) {
      return { ok: false, reason: 'status', waitedMs: Date.now() - started, status: st };
    }
    if (st.handshake) {
      return { ok: true, reason: 'ok', waitedMs: Date.now() - started, status: st };
    }
    if (Date.now() - started >= timeout) {
      return { ok: false, reason: 'timeout', waitedMs: Date.now() - started, status: st };
    }
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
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
  if (/wintun|wintun\.dll|device not found|не удалось создать/.test(t)) return '05';
  if (/invalid|parse|syntax|формат|invalid syntax/.test(t)) return '04';
  if (/ip conflict|address already assigned|conflict/.test(t)) return '10';
  return '05';
}

module.exports = {
  findWireguard,
  wireguardExists,
  run,
  currentTunnel,
  listTunnels,
  installTunnel,
  uninstallTunnel,
  tunnelStatus,
  waitForHandshake,
  classifyInstallError,
};

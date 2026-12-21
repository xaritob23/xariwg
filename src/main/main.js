'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell, Menu } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process');

const store = require('./store');
const wireguard = require('./wireguard');
const diagnostics = require('./diagnostics');
const generator = require('./generator');
const keys = require('./keys');
const warp = require('./warp');

const VERSION_FILE = path.join(__dirname, 'version.json');

function appVersion() {
  try {
    return JSON.parse(fs.readFileSync(VERSION_FILE, 'utf8'));
  } catch (e) {
    return { version: '0.0.0dr', channel: 'dr', channelName: 'development' };
  }
}

let win = null;

/* ---------- окно ---------- */

function createWindow() {
  Menu.setApplicationMenu(null);
  win = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 980,
    minHeight: 620,
    backgroundColor: '#0a0e18',
    title: 'XarWG',
    icon: path.join(__dirname, '..', '..', 'build', 'icon.png'),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  if (!app.isPackaged && process.env.XARWG_DEV) {
    win.webContents.openDevTools({ mode: 'detach' });
  }
  win.on('closed', () => (win = null));
}

/* ---------- логика подключений ---------- */

async function doConnect(profile) {
  const wgPath = wireguard.findWireguard();
  const name = wireguard.xarTunnelName(profile.name);
  const tunnels = await wireguard.listTunnels();
  const current = tunnels.ok ? (tunnels.tunnels.find((t) => t.running) || { name: null }).name : null;
  const legacyNames = store.getProfiles().map((p) => generator.slug(p.name));
  const report = await diagnostics.runAll({
    conf: profile.conf,
    wgPath,
    tunnelName: name,
    currentTunnel: current,
    tunnels: tunnels.tunnels,
    legacyNames,
  });
  store.logLine('connect attempt: ' + name + ' (current=' + (current || 'none') + ')');

  const fatal = report.find((c) => !c.ok && c.blocking);
  if (fatal) {
    store.logLine('connect failed pre-check: code ' + fatal.code + ' — ' + fatal.details);
    return diagnostics.makeFail(fatal.code, report, fatal.details);
  }

  // На всякий случай убираем «вчерашний» туннель с тем же именем (оставшийся
  // после неудачного подключения прошлой попытки).
  await wireguard.uninstallTunnel(wgPath, name);

  // IP сервера из конфига — для сопоставления строк рукопожатий в журнале
  const peerNow = keys.parseConf(profile.conf).peers[0] || {};
  const epHost = String(peerNow.Endpoint || '').split(':')[0] || '';
  const endpointIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(epHost) ? epHost : null;

  const installStart = Date.now();
  const r = await wireguard.installTunnel(wgPath, name, profile.conf);
  if (!r.ok) {
    const code = wireguard.classifyInstallError(r);
    const extra = String(r.stderr || r.error || '').slice(0, 600);
    store.logLine('connect failed install: code ' + code + ' — ' + extra);
    return diagnostics.makeFail(code, report, extra);
  }

  // Туннель создан. Теперь ЧЕСТНАЯ проверка: ждём реальное WG-рукопожатие
  // по журналу WireGuard (/dumplog). TCP-зонд в предпроверке мог только
  // предупредить — WireGuard ходит по UDP.
  try {
    if (win) win.webContents.send('app:progress', { step: 'handshake', name });
  } catch (e) { /* окно могло закрыться */ }
  const hw = await wireguard.waitForHandshake(wgPath, name, 75000, 5000, installStart, endpointIP);

  if (!hw.ok) {
    // Автоотключение + проверка, что сервис реально убрался (иначе он
    // будет мешать другим клиентам — AmneziaWG и т.п.).
    let un = await wireguard.uninstallTunnel(wgPath, name);
    if (!un.ok) {
      await new Promise((resolve) => setTimeout(resolve, 2000));
      un = await wireguard.uninstallTunnel(wgPath, name);
    }
    const still = await wireguard.listTunnels();
    const leftover = still.ok && still.tunnels.some((t) => t.name.toLowerCase() === name.toLowerCase());
    const waitedSec = Math.round(hw.waitedMs / 1000);
    store.logLine(
      'handshake not established (' + hw.reason + ' after ' + hw.waitedMs + 'ms) — uninstall ok=' +
        un.ok + (leftover ? ' LEFTOVER!' : '')
    );
    const peer = keys.parseConf(profile.conf).peers[0] || {};
    // последние строки журнала — самая полезная подсказка
    const logTail = String((hw.status && hw.status.raw) || '')
      .split(/\r?\n/)
      .slice(-4)
      .join(' ')
      .slice(0, 400);
    const report2 = report.concat([
      {
        name: 'Рукопожатие WireGuard (UDP)',
        ok: false,
        blocking: true,
        code: '03',
        details:
          'Туннель создан, но за ' + waitedSec + ' с рукопожатие не состоялось. Сервер ' + (peer.Endpoint || 'неизвестен') +
          ' не отвечает по UDP: выключен, неверный endpoint/порт, или это порт официального клиента WARP (2408), недоступный обычному WireGuard. Либо UDP-трафик блокируется (код 15)',
      },
    ]);
    const tail = logTail ? ' Последние записи журнала WireGuard: «' + logTail + '»' : '';
    const noHandshakeLines = !/handshake/i.test(String((hw.status && hw.status.raw) || ''));
    const noLinesNote = noHandshakeLines
      ? ' В журнале WireGuard нет записей о рукопожатиях вообще (это необычно) — если туннель на самом деле работает, сообщите об этом.'
      : '';
    const warn = leftover
      ? ' ВНИМАНИЕ: туннель «' + name + '» не удалось удалить автоматически — выполните «Очистка туннелей XarWG» в диагностике.'
      : '';
    return diagnostics.makeFail(
      '03',
      report2,
      'Подключение тестировалось по-настоящему: туннель «' + name + '» был создан, XarWG ждал рукопожатие ' +
        waitedSec + ' с, после чего туннель автоматически отключён. Если профиль работает в AmneziaWG с другими параметрами — сравните endpoint и порт.' +
        warn + noLinesNote + tail
    );
  }

  store.logLine('connected: ' + name + ' (handshake after ' + Math.round(hw.waitedMs / 1000) + 's)');
  return {
    ok: true,
    code: null,
    title: 'Подключение установлено',
    message: 'Подключение установлено: ' + profile.name,
    report,
    profileId: profile.id,
  };
}

async function doDisconnect(profile) {
  const wgPath = wireguard.findWireguard();
  const name = wireguard.xarTunnelName(profile.name);
  const r = await wireguard.uninstallTunnel(wgPath, name);
  store.logLine('disconnected: ' + name + ' ok=' + r.ok);
  if (!r.ok && !/does not exist|не существует|cannot find|не найден/i.test(String(r.stderr || ''))) {
    return { ok: false, message: 'Ошибка отключения: ' + String(r.stderr || r.error || 'неизвестно').slice(0, 300) };
  }
  return { ok: true, message: 'Подключение закрыто' };
}

/* ---------- IPC ---------- */

function registerIpc() {
  ipcMain.handle('app:info', () => {
    const v = appVersion();
    return {
      version: v.version,
      channel: v.channel,
      channelName: v.channelName,
      platform: process.platform,
      electron: process.versions.electron,
      node: process.versions.node,
      userData: store.baseDir(),
      dataInTemp: store.isTempDir(),
      isPackaged: app.isPackaged,
    };
  });

  ipcMain.handle('profiles:list', () => store.getProfiles());

  ipcMain.handle('profiles:save', (e, payload) => {
    const name = String((payload && payload.name) || '').trim();
    const conf = String((payload && payload.conf) || '');
    if (!name || !conf.trim()) return { ok: false, message: 'Название и конфиг обязательны' };
    const profile = Object.assign({}, payload, {
      id: (payload && payload.id) || (generator.slug(name) + '-' + Date.now().toString(36)),
      name,
      conf,
      createdAt: (payload && payload.createdAt) || new Date().toISOString(),
    });
    store.upsertProfile(profile);
    store.logLine('profile saved: ' + profile.name);
    return { ok: true, profile };
  });

  ipcMain.handle('profiles:delete', (e, payload) => {
    const id = payload && payload.profileId;
    const p = store.getProfile(id);
    if (!p) return { ok: false, message: 'Профиль не найден' };
    // если профиль подключён — сначала отключаем
    return doDisconnect(p)
      .then((r) => {
        store.deleteProfile(id);
        store.logLine('profile deleted: ' + p.name);
        return { ok: true, message: 'Профиль «' + p.name + '» удалён' };
      })
      .catch(() => {
        store.deleteProfile(id);
        return { ok: true, message: 'Профиль «' + p.name + '» удалён' };
      });
  });

  ipcMain.handle('profiles:import', async () => {
    if (!win) return { ok: false, message: 'Окно недоступно' };
    const r = await dialog.showOpenDialog(win, {
      title: 'Импорт конфигурации WireGuard',
      filters: [
        { name: 'Конфиги WireGuard', extensions: ['conf', 'wg', 'txt'] },
        { name: 'Все файлы', extensions: ['*'] },
      ],
      properties: ['openFile'],
    });
    if (r.canceled || !r.filePaths.length) return { ok: false, canceled: true };
    const file = r.filePaths[0];
    let text = '';
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (e) {
      return {
        ok: false,
        code: '13',
        message: 'Файл конфигурации не найден или повреждён: ' + e.message,
      };
    }
    if (!/\[(Interface|Peer)\]/.test(text)) {
      return {
        ok: false,
        code: '13',
        message: 'Файл не похож на конфигурацию WireGuard (нет секций [Interface]/[Peer])',
      };
    }
    const base = path.basename(file).replace(/\.[^.]+$/, '');
    const profile = {
      id: generator.slug(base) + '-' + Date.now().toString(36),
      name: base,
      conf: text,
      region: 'импорт',
      createdAt: new Date().toISOString(),
    };
    store.upsertProfile(profile);
    store.logLine('profile imported: ' + profile.name + ' из ' + file);
    return { ok: true, profile };
  });

  ipcMain.handle('generator:regions', () => generator.REGIONS);

  ipcMain.handle('warp:generate', async () => {
    store.logLine('warp: generate request');
    try {
      const r = await warp.generateWarpConfig();
      if (r.ok) store.logLine('warp: profile created, endpoint ' + r.endpoint);
      else store.logLine('warp: failed code=' + r.code + ' ' + (r.extra || '').slice(0, 200));
      return r;
    } catch (e) {
      store.logLine('warp: exception ' + e.message);
      return {
        ok: false,
        code: '00',
        title: 'Не удалось создать WARP-профиль',
        message: 'Не удалось создать WARP-профиль: внутренняя ошибка. Код ошибки: 00',
        report: [],
        extra: String(e.stack || e.message).slice(0, 400),
      };
    }
  });

  ipcMain.handle('generator:make', (e, payload) => {
    const res = generator.makeConfig(payload || {});
    if (res.ok) store.logLine('config generated: ' + (payload && payload.name));
    return res;
  });

  ipcMain.handle('keys:generate', async () => {
    try {
      return { ok: true, pair: await keys.generateKeyPair() };
    } catch (e) {
      return { ok: false, message: 'Не удалось сгенерировать ключ: ' + e.message };
    }
  });

  ipcMain.handle('keys:extract', (e, payload) => {
    const text = String((payload && payload.text) || '');
    if (!/\[(Interface|Peer)\]/.test(text)) {
      return { ok: false, message: 'Текст не похож на конфигурацию WireGuard' };
    }
    return { ok: true, data: generator.extractFromConf(text) };
  });

  ipcMain.handle('diagnostics:run', async (e, payload) => {
    const p = store.getProfile(payload && payload.profileId);
    if (!p) return { ok: false, code: '13', message: 'Файл конфигурации не найден или повреждён', report: [] };
    const wgPath = wireguard.findWireguard();
    const name = wireguard.xarTunnelName(p.name);
    const tunnels = await wireguard.listTunnels();
    const current = tunnels.ok ? (tunnels.tunnels.find((t) => t.running) || { name: null }).name : null;
    const legacyNames = store.getProfiles().map((x) => generator.slug(x.name));
    const report = await diagnostics.runAll({
      conf: p.conf,
      wgPath,
      tunnelName: name,
      currentTunnel: current,
      tunnels: tunnels.tunnels,
      legacyNames,
    });
    const fatal = report.find((c) => !c.ok && c.blocking);
    if (fatal) return diagnostics.makeFail(fatal.code, report, fatal.details);
    return {
      ok: true,
      code: null,
      title: 'Проблем не обнаружено',
      message: 'Все блокирующие проверки пройдены. Если подключение не устанавливается — скорее всего, проблема на стороне сервера. Код ошибки: 00 (нет кода)',
      report,
    };
  });

  ipcMain.handle('conn:connect', async (e, payload) => {
    const p = store.getProfile(payload && payload.profileId);
    if (!p) return diagnostics.makeFail('13', [], 'Профиль не найден в хранилище');
    if (!String(p.conf || '').trim()) return diagnostics.makeFail('13', [], 'Конфиг профиля пуст');
    try {
      return await doConnect(p);
    } catch (err) {
      store.logLine('connect exception: ' + err.message);
      return diagnostics.makeFail('00', [], String(err.stack || err.message).slice(0, 400));
    }
  });

  ipcMain.handle('conn:disconnect', async (e, payload) => {
    const p = store.getProfile(payload && payload.profileId);
    if (!p) return { ok: true, message: 'Профиль не найден — уже не подключён' };
    try {
      return await doDisconnect(p);
    } catch (err) {
      return { ok: false, message: 'Ошибка отключения: ' + err.message };
    }
  });

  ipcMain.handle('conn:status', async (e, payload) => {
    const p = store.getProfile(payload && payload.profileId);
    if (!p) return { ok: false, connected: false };
    const wgPath = wireguard.findWireguard();
    const name = wireguard.xarTunnelName(p.name);
    try {
      const peer = keys.parseConf(p.conf).peers[0] || {};
      const epHost = String(peer.Endpoint || '').split(':')[0] || '';
      const endpointIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(epHost) ? epHost : null;
      return await wireguard.tunnelStatus(wgPath, name, endpointIP);
    } catch (err) {
      return { ok: false, connected: false };
    }
  });

  ipcMain.handle('conn:current', async () => {
    try {
      const tunnel = await wireguard.currentTunnel();
      return { ok: true, tunnel };
    } catch (e) {
      return { ok: false, tunnel: null };
    }
  });

  ipcMain.handle('tunnels:list', async () => {
    const r = await wireguard.listTunnels();
    const legacy = store.getProfiles().map((x) => generator.slug(x.name).toLowerCase());
    const stale = r.ok
      ? r.tunnels.filter((t) => t.name.indexOf('XarWG-') !== 0 && legacy.indexOf(t.name.toLowerCase()) >= 0)
      : [];
    return { ok: r.ok, tunnels: r.tunnels, stale };
  });

  ipcMain.handle('tunnels:cleanup', async () => {
    const wgPath = wireguard.findWireguard();
    const legacyNames = store.getProfiles().map((x) => generator.slug(x.name));
    const r = await wireguard.removeXarWGtunnels(wgPath, legacyNames);
    if (r.ok) {
      store.logLine('tunnels cleanup: removed [' + r.removed.join(', ') + ']' +
        (r.failed.length ? ' failed [' + r.failed.map((f) => f.name).join(', ') + ']' : ''));
    } else {
      store.logLine('tunnels cleanup failed: ' + String(r.raw || '').slice(0, 300));
    }
    return r;
  });

  ipcMain.handle('settings:get', () => store.getSettings());

  ipcMain.handle('settings:set', (e, patch) => {
    const clean = {};
    for (const k of ['garland', 'sound', 'accent']) {
      if (patch && k in patch) clean[k] = patch[k];
    }
    return store.setSettings(clean);
  });

  ipcMain.handle('conf:save', async (e, payload) => {
    const defaultName =
      ((payload && payload.suggestName) || 'xarwg-profile.conf').replace(/[^a-zA-Z0-9._-]/g, '-');
    if (!win) return { ok: false, message: 'Окно недоступно' };
    const r = await dialog.showSaveDialog(win, {
      title: 'Сохранить конфигурацию',
      defaultPath: defaultName,
      filters: [{ name: 'Конфиг WireGuard', extensions: ['conf'] }],
    });
    if (r.canceled || !r.filePath) return { ok: false, canceled: true };
    fs.writeFileSync(r.filePath, String((payload && payload.conf) || ''), 'utf8');
    store.logLine('config saved to file: ' + r.filePath);
    return { ok: true, path: r.filePath };
  });

  ipcMain.handle('log:read', (e) => store.readLog(200));

  ipcMain.handle('shell:open', (e, url) => {
    if (typeof url === 'string' && /^https:\/\/(github\.com|wireguard\.com|www\.wireguard\.com)/.test(url)) {
      return shell.openExternal(url);
    }
    return Promise.resolve(false);
  });

  ipcMain.handle('app:relaunchAdmin', () => {
    if (process.platform !== 'win32') {
      return { ok: false, message: 'Перезапуск с правами администратора доступен только в Windows' };
    }
    const exe = process.execPath;
    const argPart = app.isPackaged ? '' : " -ArgumentList '" + path.join(__dirname, '..', '..') + "'";
    const cmd =
      "Start-Process -FilePath '" + exe.replace(/'/g, "''") + "' -Verb RunAs" + argPart;
    try {
      spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', cmd], {
        windowsHide: true,
        detached: true,
      });
      setTimeout(() => app.quit(), 400);
      return { ok: true, message: 'Запускаем с правами администратора…' };
    } catch (e) {
      return { ok: false, message: 'Не удалось запустить UAC: ' + e.message };
    }
  });
}

/* ---------- жизненный цикл ---------- */

// Страховка: любые необработанные ошибки логируем, а не роняем процесс молча
process.on('unhandledRejection', (reason) => {
  const msg = reason && reason.stack ? reason.stack : String(reason);
  console.error('[XarWG] Unhandled rejection:', msg);
  try { store.logLine('unhandled rejection: ' + String(reason && reason.message || reason)); } catch (e) { /* store ещё может не быть инициализирован */ }
});
process.on('uncaughtException', (err) => {
  console.error('[XarWG] Uncaught exception:', err && err.stack ? err.stack : err);
});

app.whenReady().then(() => {
  try {
    store.init(app);
    store.logLine('app ready, data dir: ' + store.baseDir() + (store.isTempDir() ? ' (TEMP — нет APPDATA)' : ''));
  } catch (e) {
    dialog.showErrorBox(
      'XarWG — ошибка запуска',
      'Не удалось создать каталог данных приложения.\n\n' + (e && e.message ? e.message : String(e)) +
        '\n\nПроверьте переменные окружения APPDATA и USERPROFILE.'
    );
    app.quit();
    return;
  }
  registerIpc();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

'use strict';

/**
 * Хранилище XarWG: профили, настройки, конфиги туннелей, логи.
 * Каталог: %APPDATA%\XarWG (Windows).
 *
 * Если app.getPath('appdata') недоступен (в окружении нет переменной APPDATA),
 * используем цепочку запасных вариантов, чтобы приложение не падало:
 *   app.getPath('appdata') → %APPDATA% → %USERPROFILE%\AppData\Roaming → %TEMP%
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

let baseDir = null;
let usingTempDir = false;

function init(app) {
  const candidates = [];

  try {
    const p = app && app.getPath ? app.getPath('appdata') : null;
    if (p) candidates.push({ dir: p, source: 'app.getPath(appdata)' });
  } catch (e) {
    console.warn('[XarWG] app.getPath(appdata) не удалось: ' + (e && e.message ? e.message : e));
  }
  if (process.env.APPDATA) candidates.push({ dir: process.env.APPDATA, source: '%APPDATA%' });
  if (process.env.USERPROFILE) {
    candidates.push({ dir: path.join(process.env.USERPROFILE, 'AppData', 'Roaming'), source: '%USERPROFILE%\\AppData\\Roaming' });
  }
  candidates.push({ dir: os.tmpdir(), source: 'временный каталог', temp: true });

  for (const c of candidates) {
    try {
      const target = path.join(c.dir, 'XarWG');
      if (!c.temp && !fs.existsSync(c.dir)) continue;
      fs.mkdirSync(target, { recursive: true });
      fs.mkdirSync(path.join(target, 'tunnels'), { recursive: true });
      fs.mkdirSync(path.join(target, 'logs'), { recursive: true });
      baseDir = target;
      usingTempDir = !!c.temp;
      if (c.temp) {
        console.warn('[XarWG] ⚠ В окружении нет APPDATA — данные временно хранятся в: ' + target);
      }
      return baseDir;
    } catch (e) {
      console.warn('[XarWG] каталог ' + c.source + ' недоступен: ' + (e && e.message ? e.message : e));
    }
  }

  throw new Error('Не удалось создать каталог данных XarWG (нет APPDATA и недоступны запасные каталоги)');
}

/** True, если данные лежат во временном каталоге (APPDATA отсутствует). */
function isTempDir() {
  return usingTempDir;
}

function base() {
  if (!baseDir) throw new Error('store.init() не выполнен');
  return baseDir;
}

function readJSON(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

function writeJSON(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function profilesFile() {
  return path.join(base(), 'profiles.json');
}

function settingsFile() {
  return path.join(base(), 'settings.json');
}

function tunnelsDir() {
  return path.join(base(), 'tunnels');
}

function logLine(msg) {
  try {
    const file = path.join(base(), 'logs', 'xarwg.log');
    const stamp = new Date().toISOString();
    let content = '';
    if (fs.existsSync(file) && fs.statSync(file).size > 1024 * 1024) {
      content = ''; // трим: оставляем лог пустым при переполнении
    } else if (fs.existsSync(file)) {
      content = fs.readFileSync(file, 'utf8');
    }
    fs.writeFileSync(file, content + '[' + stamp + '] ' + msg + '\n', 'utf8');
  } catch (e) {
    /* логи не критичны */
  }
}

function readLog(limit = 200) {
  try {
    const file = path.join(base(), 'logs', 'xarwg.log');
    if (!fs.existsSync(file)) return [];
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean);
    return lines.slice(-limit);
  } catch (e) {
    return [];
  }
}

/* ---------- профили ---------- */

function getProfiles() {
  return readJSON(profilesFile(), []);
}

function saveProfiles(list) {
  writeJSON(profilesFile(), list);
}

function getProfile(id) {
  return getProfiles().find((p) => p.id === id) || null;
}

function upsertProfile(profile) {
  const list = getProfiles();
  const i = list.findIndex((p) => p.id === profile.id);
  if (i >= 0) list[i] = profile;
  else list.unshift(profile);
  saveProfiles(list);
  return profile;
}

function deleteProfile(id) {
  const list = getProfiles();
  const next = list.filter((p) => p.id !== id);
  saveProfiles(next);
  return next.length !== list.length;
}

/* ---------- настройки ---------- */

function getSettings() {
  return Object.assign(
    { garland: true, sound: true, accent: 'indigo' },
    readJSON(settingsFile(), {})
  );
}

function setSettings(patch) {
  const next = Object.assign(getSettings(), patch);
  writeJSON(settingsFile(), next);
  return next;
}

module.exports = {
  init,
  isTempDir,
  baseDir: () => base(),
  tunnelsDir,
  logLine,
  readLog,
  getProfiles,
  saveProfiles,
  getProfile,
  upsertProfile,
  deleteProfile,
  getSettings,
  setSettings,
};

'use strict';

/**
 * Пре-старт диагностика XarWG (npm run prestart / npm run doctor).
 *
 * Типичная поломка: «Electron failed to install correctly, please delete
 * node_modules/electron and try installing again» — бинарник Electron не
 * докачался/не распаковался при npm install. Чаще всего из-за:
 *   1. слишком длинного пути проекта (лимит Windows 260 символов),
 *   2. пробелов и кириллицы в пути,
 *   3. антивируса (Kaspersky/Dr.Web/360) — карантинит electron.exe,
 *   4. прокси без авторизации в npm.
 *
 * Скрипт проверяет окружение и печатает конкретный план починки на русском.
 */

const fs = require('fs');
const path = require('path');

const isWin = process.platform === 'win32';
const exeName = isWin ? 'electron.exe' : 'electron';
const root = path.join(__dirname, '..');
const electronDir = path.join(root, 'node_modules', 'electron');
const distExe = path.join(electronDir, 'dist', exeName);
const pathTxt = path.join(electronDir, 'path.txt');

const problems = [];
const info = [];

// Node.js
const nodeMajor = Number(process.versions.node.split('.')[0]);
info.push('Node.js ' + process.versions.node + (nodeMajor >= 18 ? '' : ' — слишком старый, нужен 18+ (LTS)'));
if (nodeMajor < 18) problems.push('Node.js слишком старый (' + process.versions.node + ') — поставьте LTS (22/24/26) с nodejs.org');

// пакет electron установлен?
let electronVersion = null;
if (!fs.existsSync(path.join(electronDir, 'package.json'))) {
  problems.push('node_modules\\electron не установлен — выполните «npm install» заново');
} else {
  try {
    electronVersion = JSON.parse(fs.readFileSync(path.join(electronDir, 'package.json'), 'utf8')).version;
    info.push('electron ' + electronVersion + ' в node_modules');
    if (!fs.existsSync(pathTxt)) {
      problems.push('нет node_modules\\electron\\path.txt — установка бинарника прервалась');
    }
    if (!fs.existsSync(distExe)) {
      problems.push('нет бинарника node_modules\\electron\\dist\\' + exeName + ' — скачивание/распаковка не завершилась');
    }
  } catch (e) {
    problems.push('node_modules\\electron\\package.json повреждён: ' + e.message);
  }
}

// длина пути (Windows MAX_PATH = 260)
const distExeAbs = path.resolve(distExe);
const len = distExeAbs.length;
info.push('путь к бинарнику: ' + len + ' символов (лимит Windows — 260)');
if (len > 240) {
  problems.push(
    'путь к файлам node_modules слишком длинный (' + len + '/260) — Windows обрезает пути, ' +
      'поэтому установка Electron ломается. Перенесите проект в корень диска, например C:\\xariwg'
  );
}
if (/[а-яёА-ЯЁ]/.test(path.resolve(root))) {
  problems.push('в пути проекта есть кириллица («' + path.resolve(root) + '») — у части инструментов npm/Electron это ломает установку. Используйте латиницу, например C:\\xariwg');
}
if (/\s/.test(path.resolve(root))) {
  problems.push('в пути проекта есть пробелы («' + path.resolve(root) + '») — рекомендуется перенести в путь без пробелов, например C:\\xariwg');
}

const verbose = process.argv.includes('--verbose');
if (verbose) {
  console.log('');
  console.log('XarWG doctor — окружение:');
  info.forEach((l) => console.log('  • ' + l));
  console.log('');
}

if (problems.length) {
  console.log('');
  console.log('⛔  XarWG не может запустить Electron — бинарник не установлен.');
  console.log('');
  console.log('Обнаружено:');
  for (const p of problems) console.log('  ✕ ' + p);
  console.log('');
  console.log('Как починить (выполняйте по порядку, обычно хватает шага 1–2):');
  console.log('');
  if (isWin) {
    console.log('  1) В папке проекта выполните:');
    console.log('       rd /s /q node_modules');
    console.log('       npm cache clean --force');
    console.log('       npm install');
    console.log('');
    console.log('  2) Не помогло — перенесите проект в КОРЕНЬ диска в короткую папку');
    console.log('     без пробелов и кириллицы (сейчас: ' + path.resolve(root) + '):');
    console.log('       xcopy /E /I "сейчас" C:\\xariwg');
    console.log('       cd C:\\xariwg');
    console.log('       npm install');
    console.log('');
    console.log('  3) Если стоит антивирус (Kaspersky, Dr.Web, 360 Total и т.п.) —');
    console.log('     временно выключите «защиту в реальном времени» во время npm install,');
    console.log('     затем включите обратно.');
    console.log('');
    console.log('  4) Чтобы увидеть НАСТОЯЩУЮ ошибку скачивания, запустите вручную:');
    console.log('       node node_modules\\electron\\install.js');
    console.log('     (после npm install; выведет, на каком URL/шаге упало)');
    console.log('');
    console.log('  5) Полный разбор: docs\\BUILD_WINDOWS.md → раздел «Electron failed to install correctly»');
  } else {
    console.log('  1) rm -rf node_modules && npm cache clean --force && npm install');
    console.log('  2) node node_modules/electron/install.js   # настоящая ошибка скачивания');
    console.log('  3) docs/BUILD_WINDOWS.md → «Electron failed to install correctly»');
  }
  console.log('');
  process.exit(1);
}

console.log('✓ Electron установлен корректно (electron ' + (electronVersion || '?') + ', node ' + process.versions.node + ')');

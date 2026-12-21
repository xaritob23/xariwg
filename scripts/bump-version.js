#!/usr/bin/env node
'use strict';

/**
 * Смена версии XarWG по схеме О.В.Б#
 *
 *   О — основной релиз (крупные фичи)
 *   В — важный релиз (важные улучшения)
 *   Б — багфикс
 *   # — буква канала: r (release), a (alpha), b (beta), dr (development), s (special)
 *
 * Использование:
 *   npm run version -- 1.0.2b
 *
 * Скрипт обновляет src/version.json (версия, которую видит пользователь)
 * и package.json (числовая часть — для сборки/артефактов electron-builder).
 */

const fs = require('fs');
const path = require('path');

const CHANNELS = {
  r: 'release',
  a: 'alpha',
  b: 'beta',
  dr: 'development',
  s: 'special',
};

function main() {
  const arg = process.argv[2];
  if (!arg) {
    console.error('Использование: npm run version -- О.В.Б#');
    console.error('Пример: npm run version -- 1.0.2b');
    console.error('Буквы каналов: r, a, b, dr, s');
    process.exit(1);
  }

  const m = arg.trim().match(/^(\d+)\.(\d+)\.(\d+)([rabds]|dr)$/);
  if (!m) {
    console.error('Некорректная версия: «' + arg + '». Ожидается формат О.В.Б#, например 1.0.2b.');
    process.exit(1);
  }

  const [full, , , , letter] = m;
  const numeric = m[1] + '.' + m[2] + '.' + m[3];

  const versionFile = path.join(__dirname, '..', 'src', 'version.json');
  const versionData = JSON.parse(fs.readFileSync(versionFile, 'utf8'));
  versionData.version = full;
  versionData.channel = letter;
  versionData.channelName = CHANNELS[letter];
  fs.writeFileSync(versionFile, JSON.stringify(versionData, null, 2) + '\n');

  const packageFile = path.join(__dirname, '..', 'package.json');
  const pkg = JSON.parse(fs.readFileSync(packageFile, 'utf8'));
  pkg.version = numeric;
  fs.writeFileSync(packageFile, JSON.stringify(pkg, null, 2) + '\n');

  console.log('Версия обновлена: ' + full + ' (' + CHANNELS[letter] + ')');
}

main();

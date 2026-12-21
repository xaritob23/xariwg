'use strict';

/**
 * Ключи WireGuard (X25519, base64, 32 байта)
 * Генерация идёт через Node crypto (ECDH curve25519), без внешних зависимостей.
 * Запасной путь — wg.exe genkey, если WireGuard уже установлен.
 */

const crypto = require('crypto');
const { execFile } = require('child_process');
const path = require('path');
const fs = require('fs');

const KEY_RE = /^[A-Za-z0-9+/]{43}=$/;

// DER-префиксы X25519 (PKCS8 / SPKI) — сырой ключ всегда занимает последние 32 байта
const PKCS8_HEADER = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_HEADER = Buffer.from('302a300506032b656e032100', 'hex');

function rawToB64(raw32) {
  return Buffer.from(raw32).toString('base64');
}

function privateKeyToPkcs8(raw32) {
  return Buffer.concat([PKCS8_HEADER, raw32]);
}

/**
 * Генерация пары ключей WireGuard (X25519, 32 байта, base64)
 * через node:crypto — без нативных зависимостей.
 */
function generateKeyPairSync() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  return {
    privateKey: rawToB64(privDer.slice(-32)),
    publicKey: rawToB64(pubDer.slice(-32)),
  };
}

/**
 * Публичный ключ из закрытого: в X25519 pub = basepoint^priv,
 * поэтому достаточно обмена ключами с фиксированной базой (9, 0, …, 0).
 * Clamp'ing скаляра OpenSSL применяет сам — результат совпадает с расчётом WireGuard.
 */
function publicFromPrivate(privateKey) {
  const raw = Buffer.from(String(privateKey).trim(), 'base64');
  if (raw.length !== 32) throw new Error('Неверная длина закрытого ключа (ожидалось 32 байта)');
  const privObj = crypto.createPrivateKey({
    key: privateKeyToPkcs8(raw),
    format: 'der',
    type: 'pkcs8',
  });
  const basepoint = Buffer.alloc(32);
  basepoint[0] = 9;
  const baseObj = crypto.createPublicKey({
    key: Buffer.concat([SPKI_HEADER, basepoint]),
    format: 'der',
    type: 'spki',
  });
  const shared = crypto.diffieHellman({ privateKey: privObj, publicKey: baseObj });
  return rawToB64(shared);
}

function findWgCli() {
  if (process.platform !== 'win32') return null;
  const pf = process.env['PROGRAMFILES'] || 'C:\\Program Files';
  const candidates = [
    path.join(pf, 'WireGuard', 'wg.exe'),
    'wg.exe',
  ];
  for (const c of candidates) {
    if (c.includes(path.sep) && fs.existsSync(c)) return c;
  }
  return 'wg.exe';
}

function runWgGenkey(wgExe) {
  return new Promise((resolve, reject) => {
    execFile(wgExe, ['genkey'], { timeout: 10000, windowsHide: true }, (err, stdout, stderr) => {
      if (err) return reject(new Error('wg genkey: ' + (stderr || err.message)));
      resolve(String(stdout).trim());
    });
  });
}

async function generateKeyPair() {
  try {
    return generateKeyPairSync();
  } catch (e) {
    const wgExe = findWgCli();
    if (wgExe) {
      const priv = await runWgGenkey(wgExe);
      return { privateKey: priv, publicKey: publicFromPrivate(priv) };
    }
    throw e;
  }
}

function validateKey(key) {
  if (typeof key !== 'string') return false;
  if (!KEY_RE.test(key.trim())) return false;
  const buf = Buffer.from(key.trim(), 'base64');
  return buf.length === 32;
}

/**
 * Разбор конфига WireGuard.
 * Возвращает { interface: {...}, peers: [ {...} ], raw }
 */
function parseConf(text) {
  const conf = { interface: {}, peers: [], raw: String(text || '') };
  let current = null;

  for (const rawLine of conf.raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;

    const sec = line.match(/^\[(.+)\]$/);
    if (sec) {
      const name = sec[1].trim().toLowerCase();
      if (name === 'peer') {
        current = {};
        conf.peers.push(current);
      } else if (name === 'interface') {
        current = conf.interface;
      } else {
        current = null;
      }
      continue;
    }

    const kv = line.match(/^([^=]+?)\s*=\s*(.*)$/);
    if (!kv || !current) continue;
    const key = kv[1].trim();
    const value = kv[2].trim();
    if (key.toLowerCase() === 'allowedips') {
      current[key] = value.split(',').map((s) => s.trim()).filter(Boolean);
    } else {
      current[key] = value;
    }
  }
  return conf;
}

function isValidIpv4(s) {
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) return false;
  return s.split('.').every((p) => Number(p) <= 255);
}

/** Пространство IPv6-адресов (без префикса): полные и со сжатием «::». */
function isValidIpv6(addr) {
  if (typeof addr !== 'string' || !addr) return false;
  if (addr === '::') return true;
  if (!/^[0-9a-fA-F:]+$/.test(addr)) return false;
  if (addr.includes(':::')) return false;
  const halves = addr.split('::');
  if (halves.length > 2) return false;
  const groups = [];
  for (const half of halves) {
    if (half === '') continue;
    for (const g of half.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
      groups.push(g);
    }
  }
  if (halves.length === 2) return groups.length <= 7; // со сжатием — меньше 8 групп
  return groups.length === 8;
}

module.exports = {
  generateKeyPair,
  generateKeyPairSync,
  publicFromPrivate,
  validateKey,
  parseConf,
  isValidIpv4,
  isValidIpv6,
};

'use strict';

/**
 * Точная диагностика XarWG.
 *
 * Каждая проверка возвращает { ok, blocking, code?, details },
 * а результат подключения — конкретную причину и двузначный код:
 *   «Не удалось подключиться: нет подключения к интернету. Код ошибки: 01»
 *
 * Коды:
 *   00 — неизвестная ошибка
 *   01 — нет подключения к интернету
 *   02 — сбой разрешения DNS
 *   03 — сервер не отвечает (таймаут)
 *   04 — конфигурация содержит ошибки
 *   05 — не удалось создать виртуальный адаптер (TUN/Wintun)
 *   06 — WireGuard не установлен или не найден
 *   07 — уже активно другое подключение
 *   08 — адрес сервера (endpoint) недостижим
 *   09 — некорректные ключи
 *   10 — конфликт IP-адреса
 *   11 — рассинхрон системных часов
 *   12 — недостаточно прав (нужен администратор)
 *   13 — файл конфигурации не найден или повреждён
 *   14 — сетевой адаптер недоступен
 *   15 — соединение заблокировано (файрвол/провайдер)
 */

const net = require('net');
const dns = require('dns').promises;
const https = require('https');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const { parseConf, validateKey, publicFromPrivate, isValidIpv4 } = require('./keys');

const ERROR_MESSAGES = {
  '00': 'неизвестная ошибка',
  '01': 'нет подключения к интернету',
  '02': 'сбой разрешения DNS',
  '03': 'сервер не отвечает (таймаут)',
  '04': 'конфигурация содержит ошибки',
  '05': 'не удалось создать виртуальный адаптер',
  '06': 'WireGuard не установлен или не найден',
  '07': 'уже активно другое подключение',
  '08': 'адрес сервера недостижим',
  '09': 'некорректные ключи',
  '10': 'конфликт IP-адреса',
  '11': 'рассинхрон системных часов',
  '12': 'недостаточно прав — нужен администратор',
  '13': 'файл конфигурации не найден или повреждён',
  '14': 'сетевой адаптер недоступен',
  '15': 'соединение заблокировано (файрвол или провайдер)',
};

/* ---------- базовые инструменты ---------- */

function tcpProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = new net.Socket();
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (e) { /* ignore */ }
      resolve(Object.assign({ ms: Date.now() - started }, res));
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish({ ok: true, reason: 'ok' }));
    sock.once('timeout', () => finish({ ok: false, reason: 'timeout' }));
    sock.once('error', (err) => {
      const code = String(err.code || '');
      finish({
        ok: false,
        reason: code === 'ECONNREFUSED' ? 'refused' : code === 'ENETUNREACH' ? 'unreachable' : 'error',
        code,
      });
    });
    sock.connect(port, host);
  });
}

/* ---------- проверки ---------- */

function checkWireguard(wgPath) {
  if (process.platform !== 'win32') {
    return { ok: true, blocking: true, details: 'Проверка доступна только в Windows (пропущено в dev)' };
  }
  if (!wgPath || !String(wgPath).includes(path.sep) || !fs.existsSync(String(wgPath))) {
    return {
      ok: false,
      blocking: true,
      code: '06',
      details: 'wireguard.exe не найден. Установите WireGuard с https://www.wireguard.com/install/ и перезапустите XarWG',
    };
  }
  return { ok: true, blocking: true, details: 'Найден: ' + wgPath };
}

function checkAdmin() {
  if (process.platform !== 'win32') {
    return { ok: true, blocking: false, details: 'Проверка прав доступна только в Windows (пропущено в dev)' };
  }
  return new Promise((resolve) => {
    execFile('net', ['session'], { timeout: 5000, windowsHide: true }, (err) => {
      if (err) {
        resolve({
          ok: false,
          blocking: true,
          code: '12',
          details: 'XarWG запущен без прав администратора. WireGuard требует прав для создания виртуального адаптера',
        });
      } else {
        resolve({ ok: true, blocking: false, details: 'Запущен от имени администратора' });
      }
    });
  });
}

async function checkInternet() {
  const targets = [
    ['1.1.1.1', 443],
    ['9.9.9.9', 443],
    ['8.8.8.8', 443],
  ];
  const attempts = [];
  for (const [host, port] of targets) {
    const r = await tcpProbe(host, port, 4000);
    attempts.push(host + ':' + port + ' → ' + (r.ok ? 'ок, ' + r.ms + ' ms' : r.reason));
    if (r.ok) {
      return { ok: true, blocking: true, details: 'Сеть доступна: TCP ' + host + ':' + port + ' за ' + r.ms + ' ms' };
    }
  }
  return {
    ok: false,
    blocking: true,
    code: '01',
    details: 'Не удалось открыть TCP-соединение ни к одному шлюзу. ' + attempts.join('; ') + '. Проверьте кабель/Wi-Fi, роутер, провайдера',
  };
}

async function checkDns() {
  try {
    const started = Date.now();
    await dns.resolve4('dns.google');
    return { ok: true, blocking: true, details: 'DNS работает (dns.google разрешён за ' + (Date.now() - started) + ' ms)' };
  } catch (e) {
    const r = await tcpProbe('8.8.8.8', 53, 3000);
    if (!r.ok) {
      return {
        ok: false,
        blocking: true,
        code: '02',
        details: 'Системный DNS не отвечает, при этом и прямой путь к 8.8.8.8:53 закрыт. Проверьте сетевые настройки/провайдера',
      };
    }
    return {
      ok: false,
      blocking: true,
      code: '02',
      details: 'Имя dns.google не разрешается системным DNS (' + (e.code || e.message) + '), но сетевой путь свободен. Скорее всего, проблема в настройках DNS в роутере/ОС',
    };
  }
}

function checkConfig(conf) {
  const issues = [];
  let p;
  try {
    p = parseConf(conf);
  } catch (e) {
    return { ok: false, blocking: true, code: '04', details: 'Конфиг невозможно разобрать: ' + e.message };
  }
  if (!p.interface.PrivateKey) issues.push('в [Interface] не задан PrivateKey');
  if (!p.interface.Address) issues.push('в [Interface] не задан Address (внутренний IP)');
  if (p.peers.length === 0) issues.push('нет ни одной секции [Peer]');
  p.peers.forEach((peer, i) => {
    if (!peer.PublicKey) issues.push('в ' + (i + 1) + '-м [Peer] не задан PublicKey');
    if (!peer.Endpoint) issues.push('в ' + (i + 1) + '-м [Peer] не задан Endpoint');
    if (!peer.AllowedIPs || (Array.isArray(peer.AllowedIPs) && peer.AllowedIPs.length === 0)) {
      issues.push('в ' + (i + 1) + '-м [Peer] не задан AllowedIPs');
    }
  });
  if (issues.length) {
    return { ok: false, blocking: true, code: '04', details: issues.join('; ') };
  }
  return { ok: true, blocking: true, details: 'Формат корректен: [Interface] + ' + p.peers.length + ' [Peer]' };
}

function checkKeys(conf) {
  const issues = [];
  const p = parseConf(conf);
  const iface = p.interface;
  const peer = p.peers[0] || {};

  if (iface.PrivateKey && !validateKey(iface.PrivateKey)) {
    issues.push('PrivateKey имеет неверный формат (ожидались base64, 32 байта, 44 символа)');
  }
  if (peer.PublicKey && !validateKey(peer.PublicKey)) {
    issues.push('PublicKey пира имеет неверный формат (ожидались base64, 32 байта, 44 символа)');
  }
  if (iface.PrivateKey && validateKey(iface.PrivateKey)) {
    try {
      const pub = publicFromPrivate(iface.PrivateKey);
      if (iface.PublicKey && iface.PublicKey !== pub) {
        issues.push('PublicKey в [Interface] не совпадает с PublicKey, вычисленным из PrivateKey');
      }
    } catch (e) {
      issues.push('Не удалось вычислить PublicKey из PrivateKey: ' + e.message);
    }
  }
  if (issues.length) {
    return { ok: false, blocking: true, code: '09', details: issues.join('; ') };
  }
  return { ok: true, blocking: true, details: 'Ключи валидны (X25519, base64)' };
}

async function checkEndpointFromConf(conf) {
  const p = parseConf(conf);
  const peer = p.peers[0] || {};
  if (!peer.Endpoint) {
    return { ok: false, blocking: true, code: '04', details: 'Endpoint не задан в [Peer]' };
  }
  const m = String(peer.Endpoint).match(/^(\[[^\]]+\]|[^:]+):(\d+)$/);
  if (!m) {
    return { ok: false, blocking: true, code: '08', details: 'Endpoint «' + peer.Endpoint + '» имеет неверный формат. Ожидается host:port, например vpn.example.com:51820' };
  }
  let host = m[1];
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const port = Number(m[2]);
  if (!port || port > 65535) {
    return { ok: false, blocking: true, code: '08', details: 'Порт «' + m[2] + '» вне диапазона 1–65535' };
  }

  let ip = null;
  if (isValidIpv4(host) || host.includes(':')) {
    ip = host;
  } else {
    try {
      const ips = await dns.resolve4(host);
      ip = ips[0];
    } catch (e) {
      return {
        ok: false,
        blocking: true,
        code: '08',
        details: 'Не удалось разрешить имя сервера «' + host + '» (' + (e.code || 'NXDOMAIN') + '). Проверьте адрес в Endpoint или системный DNS',
      };
    }
  }

  // ВАЖНО: WireGuard работает по UDP, а зонд — TCP. Поэтому незакрытый TCP-порт —
  // лишь ПРЕДУПРЕЖДЕНИЕ, а не блокировка: иначе здоровые UDP-серверы (WARP и др.)
  // никогда не пройдут предпроверку. Итоговую проверку делает само подключение:
  // туннель создаётся и XarWG ждёт реальное WG-рукопожатие (см. doConnect в main.js).
  const caveat =
    ' WireGuard работает по UDP, поэтому это не приговор — подключение всё равно будет пробоваться; точный результат даст рукопожатие (коды 03/15).';
  const r = await tcpProbe(ip, port, 6000);
  if (r.ok) {
    return {
      ok: true,
      blocking: true,
      details: 'Сервер ' + host + ' (' + ip + ':' + port + ') отвечает по TCP — ' + r.ms + ' ms (WireGuard ходит по UDP, итог проверит рукопожатие)',
    };
  }
  if (r.reason === 'timeout') {
    return {
      ok: false,
      blocking: false,
      code: '03',
      details: 'TCP-порт ' + ip + ':' + port + ' не ответил за 6 секунд (таймаут).' + caveat,
    };
  }
  if (r.reason === 'refused') {
    return {
      ok: false,
      blocking: false,
      code: '08',
      details: 'TCP-порт ' + ip + ':' + port + ' закрыт (connection refused). Хост работает, но TCP не слушает.' + caveat,
    };
  }
  return {
    ok: false,
    blocking: false,
    code: '14',
    details: 'Маршрут до ' + ip + ' недоступен (' + (r.code || r.reason) + ').' + caveat,
  };
}

function checkConflict(tunnelName, currentTunnel) {
  if (currentTunnel && currentTunnel !== tunnelName) {
    return {
      ok: false,
      blocking: true,
      code: '07',
      details: 'Сейчас активно другое подключение: «' + currentTunnel + '». Отключите его перед подключением нового профиля',
    };
  }
  if (currentTunnel) {
    return { ok: true, blocking: false, details: 'Туннель «' + currentTunnel + '» уже подключён (это и есть данный профиль)' };
  }
  return { ok: true, blocking: false, details: 'Других активных туннелей нет' };
}

function checkWintun(wgPath) {
  if (process.platform !== 'win32') {
    return { ok: true, blocking: false, details: 'Проверка доступна только в Windows (пропущено в dev)' };
  }
  // Если WireGuard найден в стандартной папке установки — Wintun входит в его состав
  // (в новых версиях DLL может не лежать отдельным файлом), отдельного поиска не нужно.
  const pf = process.env['PROGRAMFILES'] || 'C:\\Program Files';
  if (wgPath && String(wgPath).toLowerCase().startsWith(pf.toLowerCase()) && fs.existsSync(String(wgPath))) {
    return { ok: true, blocking: false, details: 'WireGuard установлен — Wintun входит в его состав' };
  }
  const sysRoot = process.env['SYSTEMROOT'] || 'C:\\Windows';
  const candidates = [
    path.join(sysRoot, 'System32', 'wintun.dll'),
    path.join(process.env['PROGRAMFILES'] || 'C:\\Program Files', 'WireGuard', 'wintun.dll'),
    path.join(os.homedir(), 'Downloads', 'wintun.dll'),
  ];
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return { ok: true, blocking: false, details: 'Wintun найден: ' + c };
    } catch (e) { /* ignore */ }
  }
  return {
    ok: false,
    blocking: false,
    code: '05',
    details: 'Wintun не найден — виртуальный адаптер может не создаться. Установите/переустановите WireGuard для Windows',
  };
}

function fetchCloudflareTrace(timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      { host: '1.1.1.1', port: 443, path: '/cdn-cgi/trace', timeout: timeoutMs || 5000 },
      (res) => {
        let data = '';
        res.on('data', (d) => (data += d));
        res.on('end', () => {
          const m = data.match(/ts=(\d+)/);
          if (m) resolve(Number(m[1]));
          else reject(new Error('нет ts в trace'));
        });
      }
    );
    req.on('timeout', () => { req.destroy(new Error('таймаут')); });
    req.on('error', reject);
  });
}

async function checkClock() {
  try {
    const ts = await fetchCloudflareTrace(5000);
    const drift = Math.abs(Date.now() / 1000 - ts);
    if (drift > 90) {
      return {
        ok: false,
        blocking: false,
        code: '11',
        details: 'Системные часы сдвинуты на ~' + Math.round(drift) + ' сек относительно серверного времени. WireGuard не установит рукопожатие при сильном рассинхроне. Включите автоопределение времени',
      };
    }
    return { ok: true, blocking: false, details: 'Разница с серверным временем: ' + Math.round(drift) + ' сек' };
  } catch (e) {
    return { ok: true, blocking: false, details: 'Не удалось проверить (нет доступа к 1.1.1.1) — пропущено' };
  }
}

/* ---------- запуск полного отчёта ---------- */

/**
 * Зависшие туннели старых сборок XarWG: ставились без префикса «XarWG-»
 * (имя = slug профиля) и могут конфликтовать с туннелями AmneziaWG и других
 * клиентов (имена сервисов Windows регистронезависимы).
 */
function checkStaleTunnels(tunnels, legacyNames, tunnelName) {
  const legacy = new Set((legacyNames || []).map((n) => String(n).toLowerCase()));
  const own = String(tunnelName || '').toLowerCase();
  const stale = (tunnels || []).filter(
    (t) => t.name.indexOf('XarWG-') !== 0 && legacy.has(String(t.name).toLowerCase()) && t.name.toLowerCase() !== own
  );
  if (!stale.length) {
    return { ok: true, blocking: false, details: 'Зависших туннелей старых сборок нет' };
  }
  return {
    ok: false,
    blocking: false,
    code: '07',
    details:
      'Найдены туннели старых сборок XarWG: ' + stale.map((t) => t.name).join(', ') +
      '. Они могут мешать подключению других программ (AmneziaWG: «The object already exists»). Нажмите «Очистка туннелей XarWG»',
  };
}

async function runAll({ conf, wgPath, tunnelName, currentTunnel, tunnels, legacyNames }) {
  const results = [];
  const push = async (name, r) => {
    const value = r && typeof r.then === 'function' ? await r : r;
    results.push(Object.assign({ name }, value));
  };

  await push('WireGuard установлен', checkWireguard(wgPath));
  await push('Права администратора', checkAdmin());
  await push('Подключение к интернету', checkInternet());
  await push('Системный DNS', checkDns());
  await push('Формат конфигурации', checkConfig(conf));
  await push('Ключи (X25519)', checkKeys(conf));
  await push('Другое активное подключение', checkConflict(tunnelName, currentTunnel));
  await push('Зависшие туннели (старые сборки)', checkStaleTunnels(tunnels, legacyNames, tunnelName));
  await push('Виртуальный адаптер (Wintun)', checkWintun(wgPath));
  await push('Доступность сервера', checkEndpointFromConf(conf));
  await push('Синхронизация времени', checkClock());

  return results;
}

function makeFail(code, report, extra) {
  const reason = ERROR_MESSAGES[code] || ERROR_MESSAGES['00'];
  return {
    ok: false,
    code: String(code).padStart(2, '0'),
    title: 'Не удалось подключиться',
    message: 'Не удалось подключиться: ' + reason + '. Код ошибки: ' + String(code).padStart(2, '0'),
    report,
    extra,
  };
}

module.exports = {
  ERROR_MESSAGES,
  runAll,
  makeFail,
  tcpProbe,
};

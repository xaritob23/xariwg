'use strict';

/**
 * Генератор конфигураций WireGuard.
 * Чистая функция — без electron: удобна для тестов и переиспользования.
 */

const { parseConf, validateKey, isValidIpv4, isValidIpv6 } = require('./keys');

const REGIONS = [
  { id: 'nl-ams', label: 'Нидерланды — Амстердам', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.amsterdam.example.net:51820' },
  { id: 'de-fra', label: 'Германия — Франкфурт', dns: ['1.1.1.1', '9.9.9.9'], example: 'vpn.frankfurt.example.net:51820' },
  { id: 'de-muc', label: 'Германия — Мюнхен', dns: ['9.9.9.9', '1.1.1.1'], example: 'vpn.munich.example.net:51820' },
  { id: 'fi-hel', label: 'Финляндия — Хельсинки', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.helsinki.example.net:51820' },
  { id: 'gb-lon', label: 'Великобритания — Лондон', dns: ['1.1.1.1', '9.9.9.9'], example: 'vpn.london.example.net:51820' },
  { id: 'ch-zur', label: 'Швейцария — Цюрих', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.zurich.example.net:51820' },
  { id: 'sg-sin', label: 'Сингапур', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.singapore.example.net:51820' },
  { id: 'ae-dxb', label: 'ОАЭ — Дубай', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.dubai.example.net:51820' },
  { id: 'jp-tyo', label: 'Япония — Токио', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.tokyo.example.net:51820' },
  { id: 'us-ny', label: 'США — Нью-Йорк', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.newyork.example.net:51820' },
  { id: 'us-la', label: 'США — Лос-Анджелес', dns: ['1.1.1.1', '8.8.8.8'], example: 'vpn.la.example.net:51820' },
  { id: 'custom', label: 'Свой сервер (без региона)', dns: ['1.1.1.1', '8.8.8.8'], example: 'IP-адрес-сервера:51820' },
];

function getRegion(id) {
  return REGIONS.find((r) => r.id === id) || REGIONS[REGIONS.length - 1];
}

function slug(name) {
  const base = String(name || 'tunnel')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return base || 'tunnel';
}

/**
 * Сборка конфига из данных генератора.
 * payload:
 *   name, regionId, endpoint, publicKey, privateKey,
 *   splitTunnel (bool), allowedIps (строка, по строкам), 
 *   mtu, keepalive, dns (строка), address,
 *   postUp, postDown, fwmark, table, noInstall, replaceDefaultRoute
 * Возврат: { ok, errors: [{field, message}], conf, meta }
 */
function makeConfig(payload) {
  const errors = [];
  const p = payload || {};
  const region = getRegion(p.regionId);

  const name = String(p.name || '').trim();
  if (!name) errors.push({ field: 'name', message: 'Введите название профиля' });

  const endpoint = String(p.endpoint || '').trim();
  if (!endpoint) {
    errors.push({ field: 'endpoint', message: 'Укажите адрес сервера (host:port)' });
  } else {
    const m = endpoint.match(/^(\[[^\]]+\]|[^:]+):(\d+)$/);
    if (!m) {
      errors.push({ field: 'endpoint', message: 'Неверный формат. Ожидается host:port, например vpn.example.com:51820' });
    } else {
      const port = Number(m[2]);
      if (!port || port > 65535) errors.push({ field: 'endpoint', message: 'Порт должен быть в диапазоне 1–65535' });
    }
  }

  const privateKey = String(p.privateKey || '').trim();
  if (!validateKey(privateKey)) {
    errors.push({ field: 'privateKey', message: 'Некорректный закрытый ключ (base64, 32 байта). Сгенерируйте новый или проверьте вставку' });
  }

  const publicKey = String(p.publicKey || '').trim();
  if (!validateKey(publicKey)) {
    errors.push({ field: 'publicKey', message: 'Некорректный публичный ключ пира (base64, 32 байта)' });
  }

  const mtu = Number(p.mtu);
  if (!mtu || mtu < 1280 || mtu > 1420) {
    errors.push({ field: 'mtu', message: 'MTU должен быть в диапазоне 1280–1420' });
  }
  const keepalive = Number(p.keepalive);
  if (!Number.isInteger(keepalive) || keepalive < 0 || keepalive > 600) {
    errors.push({ field: 'keepalive', message: 'PersistentKeepalive должен быть целым от 0 до 600 (0 — отключить)' });
  }

  const dnsList = String(p.dns || '')
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const isDnsAddress = (d) =>
    isValidIpv4(d) || isValidIpv6(d) || /^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$/.test(d);
  for (const d of dnsList) {
    if (!isDnsAddress(d)) {
      errors.push({ field: 'dns', message: '«' + d + '» не похож на DNS-адрес (допустимы IPv4, IPv6 или домен)' });
    }
  }

  // Address: список через запятую, каждый элемент — IP или IP/префикс (IPv4 или IPv6).
  // Префикс опционален: WireGuard требует CIDR, поэтому нормализуем —
  // без префикса дописываем /32 (IPv4) или /128 (IPv6).
  // Покрыты «10.66.66.2/32», WARP-вид «172.16.0.2/32, 2606:4700:...:a7ce» (v6 без префикса) и т.п.
  const addressRaw = String(p.address || '').trim() || '10.66.66.2/32';
  const addrParts = addressRaw.split(',').map((s) => s.trim()).filter(Boolean);
  const badAddrs = [];
  const normAddrs = [];
  for (const part of addrParts) {
    const m4 = part.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/(\d{1,2}))?$/);
    if (m4) {
      const prefix = Number(m4[2] !== undefined ? m4[2] : 32);
      if (!isValidIpv4(m4[1]) || prefix < 8 || prefix > 32) {
        badAddrs.push(part);
      } else {
        normAddrs.push(m4[2] !== undefined ? part : m4[1] + '/32');
      }
      continue;
    }
    const m6 = part.match(/^([0-9a-fA-F:]+)(?:\/(\d{1,3}))?$/);
    if (m6 && isValidIpv6(m6[1])) {
      if (m6[2] !== undefined && (Number(m6[2]) < 1 || Number(m6[2]) > 128)) {
        badAddrs.push(part);
      } else {
        normAddrs.push(m6[2] !== undefined ? part : m6[1] + '/128');
      }
      continue;
    }
    badAddrs.push(part);
  }
  if (!normAddrs.length && !badAddrs.length) badAddrs.push(addressRaw);
  if (badAddrs.length) {
    errors.push({
      field: 'address',
      message:
        'Внутренний адрес: неверный формат «' + badAddrs.join(', ') + '». Каждый адрес — IP или IP/префикс (IPv4 или IPv6) через запятую, например 10.66.66.2/32 или 2606:4700::1',
    });
  }
  const address = normAddrs.join(', ');

  // AllowedIPs
  let allowedIps;
  if (p.splitTunnel) {
    const lines = String(p.allowedIps || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'));
    if (!lines.length) {
      errors.push({ field: 'allowedIps', message: 'Для раздельного туннелирования укажите хотя бы один IP/CIDR/домен' });
    }
    for (const item of lines) {
      const isCidr = item.includes('/') && item.split('/')[0].includes('.');
      const isIp = isValidIpv4(item);
      const isDomain = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(item);
      const isV6Cidr = item.includes('/') && item.includes(':');
      if (!isIp && !isCidr && !isDomain && !isV6Cidr) {
        errors.push({ field: 'allowedIps', message: '«' + item + '» не похож на IP, CIDR или домен' });
      }
    }
    allowedIps = lines.join(', ');
  } else {
    allowedIps = '0.0.0.0/0, ::/0';
  }

  if (errors.length) {
    return { ok: false, errors, conf: null, meta: null };
  }

  // Собираем конфиг
  const iface = ['[Interface]'];
  iface.push('Address = ' + address);
  if (dnsList.length) iface.push('DNS = ' + dnsList.join(', '));
  iface.push('MTU = ' + mtu);
  iface.push('PrivateKey = ' + privateKey);
  if (p.postUp) iface.push('PostUp = ' + String(p.postUp).trim());
  if (p.postDown) iface.push('PostDown = ' + String(p.postDown).trim());
  if (p.fwmark) iface.push('FirewallMark = ' + String(p.fwmark).trim());
  if (p.table) iface.push('Table = ' + String(p.table).trim());
  if (p.noInstall) iface.push('NoInstall = true');
  if (p.replaceDefaultRoute !== undefined && p.replaceDefaultRoute === false) {
    iface.push('# ReplaceDefaultRoute отключено');
  }

  const peer = ['[Peer]'];
  peer.push('PublicKey = ' + publicKey);
  peer.push('AllowedIPs = ' + allowedIps);
  peer.push('Endpoint = ' + endpoint);
  peer.push('PersistentKeepalive = ' + keepalive);
  if (p.keepalive !== 0 && p.preset) {
    // ничего дополнительно
  }

  const header = [
    '# XarWG — сгенерировано ' + new Date().toISOString(),
    '# Профиль: ' + name,
    '# Регион: ' + region.label,
    p.splitTunnel ? '# Режим: раздельное туннелирование (только списанные IP/домены)' : '# Режим: весь трафик через туннель',
    '',
  ].join('\n');

  const conf = header + iface.join('\n') + '\n\n' + peer.join('\n') + '\n';

  return {
    ok: true,
    errors: [],
    conf,
    meta: {
      region: region.label,
      endpoint,
      allowedIps,
      tunnelName: slug(name),
      splitTunnel: !!p.splitTunnel,
      parse: parseConf(conf),
    },
  };
}

/** Извлечение ключей и endpoint из чужого .conf (для импорта в генератор). */
function extractFromConf(text) {
  const p = parseConf(text);
  const peer = p.peers[0] || {};
  return {
    privateKey: p.interface.PrivateKey || '',
    publicKey: peer.PublicKey || '',
    endpoint: peer.Endpoint || '',
    dns: Array.isArray(p.interface.DNS)
      ? p.interface.DNS.join(', ')
      : String(p.interface.DNS || ''),
    address: p.interface.Address || '',
    mtu: p.interface.MTU || '',
    keepalive: peer.PersistentKeepalive || '',
  };
}

module.exports = { REGIONS, getRegion, makeConfig, extractFromConf, slug };

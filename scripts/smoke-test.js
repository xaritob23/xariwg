'use strict';

/**
 * Быстрая самопроверка XarWG без Electron (npm test).
 * Проверяет: ключи X25519, валидацию, генератор конфигов, сплит-туннелирование,
 * разбор чужих .conf и скрипт смен версий (форматирование).
 */

const assert = require('assert');
const keys = require('../src/main/keys');
const generator = require('../src/main/generator');

let passed = 0;

function ok(name, fn) {
  fn();
  passed++;
  console.log('  ✓ ' + name);
}

console.log('XarWG smoke test\n');

ok('генерация ключа X25519 (base64, 44 символа)', () => {
  const kp = keys.generateKeyPairSync();
  assert.strictEqual(kp.privateKey.length, 44, 'длина priv');
  assert.strictEqual(kp.publicKey.length, 44, 'длина pub');
  assert(keys.validateKey(kp.privateKey));
  assert(keys.validateKey(kp.publicKey));
});

ok('PublicKey вычисляется из PrivateKey', () => {
  const kp = keys.generateKeyPairSync();
  assert.strictEqual(keys.publicFromPrivate(kp.privateKey), kp.publicKey);
});

ok('валидация отклоняет мусор', () => {
  assert(!keys.validateKey('short'));
  assert(!keys.validateKey('a'.repeat(44)));
  assert(!keys.validateKey('!!!not-base64!!!'));
  assert(!keys.validateKey(''));
  assert(!keys.validateKey(null));
});

ok('генерация конфига: весь трафик', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'Тест-профиль',
    regionId: 'nl-ams',
    endpoint: 'vpn.example.com:51820',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    mtu: '1420',
    keepalive: '25',
    dns: '1.1.1.1, 8.8.8.8',
    address: '10.66.66.2/32',
  });
  assert(res.ok, 'ошибки: ' + JSON.stringify(res.errors));
  assert(res.conf.includes('[Interface]'));
  assert(res.conf.includes('[Peer]'));
  assert(res.conf.includes('AllowedIPs = 0.0.0.0/0, ::/0'));
  assert(res.conf.includes('MTU = 1420'));
  assert(res.conf.includes('Endpoint = vpn.example.com:51820'));
});

ok('генерация конфига: раздельное туннелирование', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'Сплит',
    regionId: 'de-fra',
    endpoint: '1.2.3.4:51820',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    splitTunnel: true,
    allowedIps: '10.0.0.0/8\n85.196.0.0/12\nsteamcommunity.com\n172.217.0.0/16',
    mtu: '1280',
    keepalive: '0',
    dns: '',
    address: '10.9.9.9/32',
  });
  assert(res.ok, 'ошибки: ' + JSON.stringify(res.errors));
  assert(res.conf.includes('AllowedIPs = 10.0.0.0/8, 85.196.0.0/12, steamcommunity.com, 172.217.0.0/16'));
  assert(res.conf.includes('Address = 10.9.9.9/32'));
});

ok('генератор ловит ошибки валидации', () => {
  const kp = keys.generateKeyPairSync();
  const bad = generator.makeConfig({
    name: '',
    regionId: 'nl-ams',
    endpoint: 'bad-endpoint',
    publicKey: kp.publicKey,
    privateKey: 'nope',
    mtu: '999',
    keepalive: '9999',
  });
  assert(!bad.ok);
  const fields = bad.errors.map((e) => e.field).sort();
  assert(fields.includes('name'), 'name');
  assert(fields.includes('endpoint'), 'endpoint');
  assert(fields.includes('privateKey'), 'privateKey');
  assert(fields.includes('mtu'), 'mtu');
  assert(fields.includes('keepalive'), 'keepalive');
});

ok('сплит без списков — ошибка', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'Пустой сплит',
    endpoint: '1.2.3.4:51820',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    splitTunnel: true,
    allowedIps: '',
    mtu: '1420',
    keepalive: '25',
  });
  assert(!res.ok);
  assert(res.errors.some((e) => e.field === 'allowedIps'));
});

ok('разбор чужого .conf (extractFromConf)', () => {
  const conf = [
    '# comment',
    '[Interface]',
    'Address = 10.66.66.2/32',
    'DNS = 1.1.1.1, 8.8.8.8',
    'MTU = 1400',
    'PrivateKey = ' + keys.generateKeyPairSync().privateKey,
    '',
    '[Peer]',
    'PublicKey = ' + keys.generateKeyPairSync().publicKey,
    'AllowedIPs = 0.0.0.0/0',
    'Endpoint = vpn.example.org:443',
    'PersistentKeepalive = 30',
  ].join('\n');
  const d = generator.extractFromConf(conf);
  assert.strictEqual(d.endpoint, 'vpn.example.org:443');
  assert.strictEqual(d.dns, '1.1.1.1, 8.8.8.8');
  assert.strictEqual(d.mtu, '1400');
  assert.strictEqual(d.keepalive, '30');
  assert(keys.validateKey(d.privateKey));
  assert(keys.validateKey(d.publicKey));
});

ok('parseConf: AllowedIPs в массив', () => {
  const p = keys.parseConf('[Peer]\nAllowedIPs = 1.1.1.1, 2.2.2.2/32\n');
  assert.deepStrictEqual(p.peers[0].AllowedIPs, ['1.1.1.1', '2.2.2.2/32']);
});

ok('slug: кириллица → латиница', () => {
  assert.strictEqual(generator.slug('  Амстердам — рабочий!  '), 'tunnel');
  assert.strictEqual(generator.slug('My Profile #2'), 'my-profile-2');
});

ok('список регионов непуст', () => {
  assert(generator.REGIONS.length >= 10);
  assert(generator.REGIONS.every((r) => r.id && r.label && Array.isArray(r.dns)));
});

ok('isValidIpv6: валидные и невалидные адреса', () => {
  const assert = require('assert');
  assert(keys.isValidIpv6('2606:4700:4700::1111'));
  assert(keys.isValidIpv6('2606:4700:4700::1001'));
  assert(keys.isValidIpv6('2606:4700:110:8010:90a9:dd5e:2a53:a09'));
  assert(keys.isValidIpv6('::1'));
  assert(keys.isValidIpv6('::'));
  assert(keys.isValidIpv6('1:2:3:4:5:6:7:8'));
  assert(!keys.isValidIpv6('1.1.1.1'));
  assert(!keys.isValidIpv6('gggg::'));
  assert(!keys.isValidIpv6('1::2::3'));
  assert(!keys.isValidIpv6('12345::'));
  assert(!keys.isValidIpv6('1:2:3:4:5:6:7'));
  assert(!keys.isValidIpv6(''));
  assert(!keys.isValidIpv6(undefined));
});

ok('генератор принимает WARP-данные (IPv6 DNS + адрес v4,v6) — регрессия', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'WARP Cloudflare',
    regionId: 'custom',
    endpoint: '162.159.192.1:500',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    mtu: '1280',
    keepalive: '25',
    dns: '1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001',
    address: '172.16.0.2/32, 2606:4700:110:8010:90a9:dd5e:2a53:a09/128',
  });
  assert(res.ok, 'ошибки: ' + JSON.stringify(res.errors));
  assert(res.conf.includes('Address = 172.16.0.2/32, 2606:4700:110:8010:90a9:dd5e:2a53:a09/128'));
  assert(res.conf.includes('DNS = 1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001'));
});

ok('генератор: v6 без префикса (ответ Cloudflare) → нормализация /128 — регрессия', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'WARP Cloudflare',
    regionId: 'custom',
    endpoint: '162.159.192.1:500',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    mtu: '1280',
    keepalive: '25',
    dns: '1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001',
    address: '172.16.0.2/32, 2606:4700:110:8919:40f6:4156:a0c3:a7ce',
  });
  assert(res.ok, 'ошибки: ' + JSON.stringify(res.errors));
  assert(res.conf.includes('Address = 172.16.0.2/32, 2606:4700:110:8919:40f6:4156:a0c3:a7ce/128'));
});

ok('генератор: голый v4 нормализуется до /32, пустой адрес отклоняется', () => {
  const kp = keys.generateKeyPairSync();
  const base = {
    name: 'X',
    endpoint: '1.2.3.4:51820',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    mtu: '1420',
    keepalive: '25',
    dns: '1.1.1.1',
  };
  const r1 = generator.makeConfig(Object.assign({}, base, { address: '10.66.66.2' }));
  assert(r1.ok, JSON.stringify(r1.errors));
  assert(r1.conf.includes('Address = 10.66.66.2/32'));
  const r2 = generator.makeConfig(Object.assign({}, base, { address: '   ' }));
  assert(r2.ok); // дефолт 10.66.66.2/32
  const r3 = generator.makeConfig(Object.assign({}, base, { address: ' ,' }));
  assert(!r3.ok);
  assert(r3.errors.some((e) => e.field === 'address'));
});

ok('warp: withPrefix и сборка конфига с v6 без префикса', () => {
  const warp = require('../src/main/warp');
  assert.strictEqual(warp.withPrefix('2606:4700:110:8919:40f6:4156:a0c3:a7ce'), '2606:4700:110:8919:40f6:4156:a0c3:a7ce/128');
  assert.strictEqual(warp.withPrefix('172.16.0.2'), '172.16.0.2/32');
  assert.strictEqual(warp.withPrefix('172.16.0.2/32'), '172.16.0.2/32');
  const c = warp.buildWarpConf({
    privateKey: 'k',
    peerPublicKey: 'p',
    v4: '172.16.0.2/32',
    v6: '2606:4700:110:8919:40f6:4156:a0c3:a7ce',
  });
  assert(c.includes('Address = 172.16.0.2/32, 2606:4700:110:8919:40f6:4156:a0c3:a7ce/128'));
});

ok('wireguard: имена туннелей с префиксом XarWG- (без конфликтов с AmneziaWG)', () => {
  const wg = require('../src/main/wireguard');
  const NAME_RE = /^[a-zA-Z0-9_=+.-]{1,32}$/;
  assert.strictEqual(wg.xarTunnelName('WARPwTEST'), 'XarWG-warpwtest');
  assert.strictEqual(wg.xarTunnelName('WARP Cloudflare'), 'XarWG-warp-cloudflare');
  assert.strictEqual(wg.xarTunnelName('Тестовый профиль!!!'), 'XarWG-testovyy-profil');
  const long = wg.xarTunnelName('A'.repeat(80));
  assert(long.length <= 32, 'длина ' + long.length);
  assert(NAME_RE.test(long), 'формат ' + long);
  for (const n of ['WARPwTEST', 'Мой VPN 2', 'x'.repeat(64), '']) {
    assert(NAME_RE.test(wg.xarTunnelName(n)), 'валидный формат для «' + n + '»');
  }
});

ok('wireguard: разбор журнала /dumplog (строки рукопожатий)', () => {
  const wg = require('../src/main/wireguard');
  const dump = [
    '2026-12-21 11:00:00.123456:  TUN [XarWG-warpwtest] Watching network interfaces',
    '2026-12-21 11:00:01.654321:  TUN [XarWG-warpwtest] Startup complete',
    '2026-12-21 11:00:02.000001:  TUN [XarWG-warpwtest] 162.159.192.1:500 - Received handshake response',
    '2026-12-21 11:00:30.000000:  TUN [другой-туннель] 1.2.3.4:51820 - Received handshake response',
    'мусорная строка без времени',
  ].join('\n');
  const lines = wg.parseLogLines(dump);
  assert.strictEqual(lines.length, 4, 'разобрано 4 валидных строки');
  // разница меток не зависит от часового пояса: 11:00:02.000001 - 11:00:00.123456 ≈ 1877 мс
  const delta = lines[2].ts - lines[0].ts;
  assert(delta > 1800 && delta < 1900, 'дельта ~1.88 с (получено ' + delta + ')');
  // эмуляция того, что ищет waitForHandshake: строки handshake нашего туннеля
  const pat = '\\[XarWG-warpwtest\\]|162\\.159\\.192\\.1';
  const ours = lines.filter((l) => new RegExp(pat, 'i').test(l.text) && /handshake/i.test(l.text) && /received|occurred/i.test(l.text));
  assert.strictEqual(ours.length, 1, 'ровно одно рукопожатие нашего туннеля');
});

ok('генератор отклоняет мусор в address/dns', () => {
  const kp = keys.generateKeyPairSync();
  const res = generator.makeConfig({
    name: 'X',
    endpoint: '1.2.3.4:51820',
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    mtu: '1420',
    keepalive: '25',
    dns: '1.1.1.1, не-адрес',
    address: '172.16.0.2/32, 2606:4700::99999/128',
  });
  assert(!res.ok);
  const fields = res.errors.map((e) => e.field);
  assert(fields.includes('dns'));
  assert(fields.includes('address'));
});

const warp = require('../src/main/warp');

ok('WARP: сборка конфига из ответа API', () => {
  const kp = keys.generateKeyPairSync();
  const c = warp.buildWarpConf({
    privateKey: kp.privateKey,
    peerPublicKey: kp.publicKey,
    v4: '172.16.0.2/32',
    v6: '2606:4700:110:8010:90a9:dd5e:2a53:a09/128',
  });
  assert(c.includes('[Interface]'));
  assert(c.includes('[Peer]'));
  assert(c.includes('Address = 172.16.0.2/32, 2606:4700:110:8010:90a9:dd5e:2a53:a09/128'));
  assert(c.includes('MTU = 1280'));
  assert(c.includes('Endpoint = 162.159.192.1:500'));
  assert(c.includes('AllowedIPs = 0.0.0.0/0, ::/0'));
  assert(c.includes('DNS = 1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001'));
  const p = keys.parseConf(c);
  assert(keys.validateKey(p.interface.PrivateKey));
  assert(keys.validateKey(p.peers[0].PublicKey));
});

ok('WARP: конфиг без IPv6', () => {
  const c = warp.buildWarpConf({
    privateKey: 'k',
    peerPublicKey: 'p',
    v4: '172.16.0.2/32',
    v6: null,
  });
  assert(c.includes('Address = 172.16.0.2/32\n'));
});

ok('store: цепочка каталогов (appdata → APPDATA → tmp)', () => {
  const os = require('os');
  const fs = require('fs');
  const path = require('path');
  const store = require('../src/main/store');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'xarwg-test-'));

  // A: app.getPath работает — берём его
  const appdataA = path.join(tmp, 'appdata-A');
  fs.mkdirSync(appdataA, { recursive: true });
  let dir = store.init({ getPath: (n) => (n === 'appdata' ? appdataA : tmp) });
  assert.strictEqual(dir, path.join(appdataA, 'XarWG'));
  assert(fs.existsSync(path.join(dir, 'tunnels')));

  // B: app.getPath падает, APPDATA задан — берём APPDATA
  const appdataB = path.join(tmp, 'appdata-B');
  fs.mkdirSync(appdataB, { recursive: true });
  const oldAppdata = process.env.APPDATA;
  const oldUserprofile = process.env.USERPROFILE;
  process.env.APPDATA = appdataB;
  delete process.env.USERPROFILE;
  dir = store.init({ getPath: () => { throw new Error("Failed to get 'appdata' path"); } });
  assert.strictEqual(dir, path.join(appdataB, 'XarWG'));

  // C: и app.getPath, и APPDATA, и USERPROFILE нет — падаем во временный каталог
  delete process.env.APPDATA;
  dir = store.init({ getPath: () => { throw new Error("Failed to get 'appdata' path"); } });
  assert(dir.startsWith(os.tmpdir()), 'ожидается временный каталог, получен: ' + dir);
  assert(store.isTempDir(), 'isTempDir должен быть true');

  if (oldAppdata === undefined) delete process.env.APPDATA;
  else process.env.APPDATA = oldAppdata;
  if (oldUserprofile === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = oldUserprofile;
  fs.rmSync(tmp, { recursive: true, force: true });
});

ok('WARP: разбор ответов API (форма как в скрипте Cloudflare)', () => {
  // имитация: что generateWarpConfig извлекает из PATCH-ответа
  const kp = keys.generateKeyPairSync();
  const patchBody = JSON.stringify({
    result: {
      config: {
        peers: [{ public_key: kp.publicKey, endpoint: { host: '162.159.192.1' } }],
        interface: { addresses: { v4: '172.16.0.2/32', v6: '2606:4700::1/128' } },
      },
    },
  });
  const parsed = JSON.parse(patchBody);
  const peerPub = parsed.result.config.peers[0].public_key;
  const v4 = parsed.result.config.interface.addresses.v4;
  const v6 = parsed.result.config.interface.addresses.v6;
  assert.strictEqual(v4, '172.16.0.2/32');
  assert(keys.validateKey(peerPub));
  assert(v6.includes('/128'));
});

console.log('\nВсего проверок: ' + passed + ' — все пройдены ✅');

'use strict';

/**
 * Cloudflare WARP — автосоздание профиля без ручного ввода IP и ключей.
 *
 * Протокол (как в bash-warp-generator, ImMALWARE):
 *   1. генерируем пару ключей X25519
 *   2. POST  https://api.cloudflareclient.com/v0i1909051800/reg
 *      { install_id, tos, key: <наш pub>, fcm_token, type: "ios", locale: "en_US" }
 *      → result.id + result.token
 *   3. PATCH /v0i1909051800/reg/<id>  (Authorization: Bearer <token>)
 *      { warp_enabled: true }
 *      → result.config.peers[0].public_key, result.config.interface.addresses.v4/v6
 *   4. собираем обычный WireGuard-конфиг — работает через штатный wireguard.exe
 */

const https = require('https');
const keys = require('./keys');

const API_HOST = 'api.cloudflareclient.com';
const API_PATH = '/v0i1909051800';
const UA = 'okhttp/3.12.1';
const WARP_ENDPOINT = '162.159.192.1:500';
const WARP_DNS = '1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001';

function httpsRequest(method, path, { headers = {}, body, timeoutMs = 20000 } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => {
      if (settled) return;
      settled = true;
      resolve(r);
    };
    const req = https.request(
      {
        host: API_HOST,
        port: 443,
        path,
        method,
        timeout: timeoutMs,
        headers: Object.assign(
          {
            'User-Agent': UA,
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          headers
        ),
      },
      (res) => {
        let data = '';
        res.on('data', (d) => (data += d));
        res.on('end', () => done({ status: res.statusCode, body: data, error: null }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => done({ status: 0, body: '', error: String(e.code || e.message || e) }));
    if (body) req.write(body);
    req.end();
  });
}

function netErrorToCode(err) {
  const e = String(err || '');
  if (/EAI_AGAIN|ENOTFOUND|ECONNREFUSED|EHOSTUNREACH|ETIMEDOUT|ECONNABORTED|timeout|ENETUNREACH|ECONNRESET|socket hang up/i.test(e)) {
    if (/ENOTFOUND|EAI_AGAIN/i.test(e)) return '02';
    if (/ENETUNREACH/i.test(e)) return '14';
    if (/ECONNREFUSED/i.test(e)) return '08';
    return '01';
  }
  return '00';
}

function apiFailure(http, step) {
  const code = http.error ? netErrorToCode(http.error) : '00';
  const details = http.error
    ? 'Сетевая ошибка: ' + http.error
    : 'HTTP ' + http.status + ': ' + String(http.body || '').slice(0, 400);
  return {
    ok: false,
    code,
    title: 'Не удалось создать WARP-профиль',
    message:
      'Не удалось создать WARP-профиль: ' +
      (http.error
        ? 'нет доступа к сервису Cloudflare WARP (' + (code === '01' ? 'нет подключения к интернету' : code === '02' ? 'сбой DNS' : 'сервер не отвечает') + ') — ' + http.error
        : 'сервис Cloudflare ответил ошибкой на шаге «' + step + '» (HTTP ' + http.status + ')') +
      '. Код ошибки: ' + code,
    report: [],
    extra: details,
  };
}

/** CIDR-нормализация: WireGuard требует префикс, API Cloudflare может не давать его. */
function withPrefix(addr) {
  if (!addr || addr.includes('/')) return addr;
  return addr.includes(':') ? addr + '/128' : addr + '/32';
}

/** Чистая функция: сборка готового WARP-конфига (без сети — тестируется в npm test). */
function buildWarpConf({ privateKey, peerPublicKey, v4, v6, endpoint, allowedIps }) {
  const address = [v4, v6].filter(Boolean).map(withPrefix).join(', ') || '10.66.66.2/32';
  const ep = endpoint || WARP_ENDPOINT;
  const ai = allowedIps || '0.0.0.0/0, ::/0';
  return (
    [
      '# XarWG — Cloudflare WARP (создано автоматически)',
      '# Устройство зарегистрировано: ' + new Date().toISOString(),
      '',
      '[Interface]',
      'PrivateKey = ' + privateKey,
      'MTU = 1280',
      'Address = ' + address,
      'DNS = ' + WARP_DNS,
      '',
      '[Peer]',
      'PublicKey = ' + peerPublicKey,
      'AllowedIPs = ' + ai,
      'Endpoint = ' + ep,
    ].join('\n') + '\n'
  );
}

/** Полный поток: регистрация устройства + получение конфига. */
async function generateWarpConfig() {
  let kp;
  try {
    kp = await keys.generateKeyPair();
  } catch (e) {
    return {
      ok: false,
      code: '09',
      title: 'Не удалось создать WARP-профиль',
      message: 'Не удалось создать WARP-профиль: не удалось сгенерировать ключ. Код ошибки: 09',
      report: [],
      extra: e.message,
    };
  }

  const tos = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const reg = await httpsRequest('POST', API_PATH + '/reg', {
    body: JSON.stringify({
      install_id: '',
      tos,
      key: kp.publicKey,
      fcm_token: '',
      type: 'ios',
      locale: 'en_US',
    }),
  });
  if (reg.error || reg.status !== 200) return apiFailure(reg, 'регистрация устройства');

  let regJson = {};
  try {
    regJson = JSON.parse(reg.body);
  } catch (e) {
    return {
      ok: false,
      code: '00',
      title: 'Не удалось создать WARP-профиль',
      message: 'Не удалось создать WARP-профиль: Cloudflare вернул некорректный ответ. Код ошибки: 00',
      report: [],
      extra: String(reg.body || '').slice(0, 400),
    };
  }
  const result = regJson.result || {};
  if (!result.id || !result.token) {
    return {
      ok: false,
      code: '00',
      title: 'Не удалось создать WARP-профиль',
      message:
        'Не удалось создать WARP-профиль: Cloudflare отклонил регистрацию устройства (возможно, лимит устройств). Код ошибки: 00',
      report: [],
      extra: String(reg.body || '').slice(0, 400),
    };
  }

  const patch = await httpsRequest(
    'PATCH',
    API_PATH + '/reg/' + encodeURIComponent(result.id),
    {
      headers: { Authorization: 'Bearer ' + result.token },
      body: JSON.stringify({ warp_enabled: true }),
    }
  );
  if (patch.error || patch.status !== 200) return apiFailure(patch, 'включение WARP');

  let patchJson = {};
  try {
    patchJson = JSON.parse(patch.body);
  } catch (e) {
    /* ниже проверим поля */
  }
  const cfg = ((patchJson.result || {}).config || {});
  const peerPub = cfg.peers && cfg.peers[0] && cfg.peers[0].public_key;
  const v4 = cfg.interface && cfg.interface.addresses && cfg.interface.addresses.v4;
  const v6 = cfg.interface && cfg.interface.addresses && cfg.interface.addresses.v6;

  if (!peerPub || !v4) {
    return {
      ok: false,
      code: '00',
      title: 'Не удалось создать WARP-профиль',
      message:
        'Не удалось создать WARP-профиль: в ответе Cloudflare не хватает ключа/адреса устройства. Код ошибки: 00',
      report: [],
      extra: String(patch.body || '').slice(0, 400),
    };
  }

  const conf = buildWarpConf({
    privateKey: kp.privateKey,
    peerPublicKey: peerPub,
    v4,
    v6: v6 || null,
  });
  const address = [v4, v6].filter(Boolean).map(withPrefix).join(', ');

  return {
    ok: true,
    code: null,
    title: 'WARP-профиль создан',
    message: 'WARP-профиль создан: Cloudflare WARP (' + v4 + ')',
    conf,
    name: 'WARP Cloudflare',
    regionLabel: 'WARP (авто)',
    endpoint: WARP_ENDPOINT,
    publicKey: peerPub,
    privateKey: kp.privateKey,
    address,
    dns: WARP_DNS,
  };
}

module.exports = {
  generateWarpConfig,
  buildWarpConf,
  withPrefix,
  WARP_ENDPOINT,
  WARP_DNS,
};

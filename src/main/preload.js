'use strict';

const { contextBridge, ipcRenderer } = require('electron');

const ALLOWED = new Set([
  'app:info',
  'profiles:list',
  'profiles:save',
  'profiles:delete',
  'profiles:import',
  'generator:regions',
  'generator:make',
  'warp:generate',
  'keys:generate',
  'keys:extract',
  'diagnostics:run',
  'conn:connect',
  'conn:disconnect',
  'conn:status',
  'conn:current',
  'tunnels:list',
  'tunnels:cleanup',
  'settings:get',
  'settings:set',
  'conf:save',
  'log:read',
  'shell:open',
  'app:relaunchAdmin',
]);

contextBridge.exposeInMainWorld('xar', {
  invoke(channel, payload) {
    if (!ALLOWED.has(channel)) {
      return Promise.reject(new Error('Канал IPC не разрешён: ' + channel));
    }
    return ipcRenderer.invoke(channel, payload);
  },
  /** Подписка на прогресс долгих операций (например, ожидание WG-рукопожатия).
   *  Возвращает функцию отписки. */
  onProgress(cb) {
    if (typeof cb !== 'function') return () => {};
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('app:progress', listener);
    return () => ipcRenderer.removeListener('app:progress', listener);
  },
  platform: process.platform,
});

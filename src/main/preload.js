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
  platform: process.platform,
});

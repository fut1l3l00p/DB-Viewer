'use strict';

const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('forensicApi', {
  isElectron: true,
  invoke: (channel, args) => ipcRenderer.invoke(`fdbv:${channel}`, args ?? {}),
  getPathForFile: (file) => {
    try {
      return webUtils.getPathForFile(file);
    } catch {
      return file && typeof file.path === 'string' ? file.path : '';
    }
  },
});

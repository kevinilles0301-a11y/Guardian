const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('guardian', {
  pickFolder: () => ipcRenderer.invoke('dialog:pick-folder'),

  startScan: (targetPath) => ipcRenderer.invoke('scan:start', targetPath),
  cancelScan: () => ipcRenderer.invoke('scan:cancel'),
  onScanProgress: (cb) => ipcRenderer.on('scan:progress', (e, data) => cb(data)),
  onScheduledComplete: (cb) => ipcRenderer.on('scan:scheduled-complete', (e, count) => cb(count)),

  listQuarantine: () => ipcRenderer.invoke('quarantine:list'),
  quarantineFile: (filePath, reason) => ipcRenderer.invoke('quarantine:file', filePath, reason),
  restoreQuarantine: (id) => ipcRenderer.invoke('quarantine:restore', id),
  deleteQuarantine: (id) => ipcRenderer.invoke('quarantine:delete', id),

  getSettings: () => ipcRenderer.invoke('settings:get'),
  setSettings: (settings) => ipcRenderer.invoke('settings:set', settings),

  showInFolder: (filePath) => ipcRenderer.invoke('shell:show-in-folder', filePath)
});

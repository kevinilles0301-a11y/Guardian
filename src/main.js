const { app, BrowserWindow, ipcMain, dialog, Notification, Menu, shell } = require('electron');
const path = require('path');
const Store = require('electron-store');

const Scanner = require('./scanner');
const Quarantine = require('./quarantine');
const Scheduler = require('./scheduler');

const store = new Store({
  defaults: {
    vtApiKey: '',
    scheduleEnabled: false,
    scheduleIntervalHours: 24,
    scheduleTargets: [],
    lastScanResults: [],
    knownGoodHashes: {} // cache of hashes already confirmed clean, to avoid re-querying VT
  }
});

let mainWindow;
let scanner;
let quarantine;
let scheduler;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1000,
    height: 700,
    minWidth: 760,
    minHeight: 520,
    backgroundColor: '#11131a',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  });

  Menu.setApplicationMenu(null);
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

app.whenReady().then(() => {
  quarantine = new Quarantine(app.getPath('userData'));
  scanner = new Scanner({ store, quarantine });
  scheduler = new Scheduler({ store, scanner, notify: notifyThreats });

  createWindow();
  scheduler.start();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

function notifyThreats(count) {
  if (count <= 0) return;
  if (Notification.isSupported()) {
    new Notification({
      title: 'Guardian — Threats found',
      body: `Scheduled scan flagged ${count} file(s). Open Guardian to review.`
    }).show();
  }
  if (mainWindow) mainWindow.webContents.send('scan:scheduled-complete', count);
}

// ---------- IPC handlers ----------

ipcMain.handle('dialog:pick-folder', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    properties: ['openDirectory']
  });
  if (result.canceled || result.filePaths.length === 0) return null;
  return result.filePaths[0];
});

ipcMain.handle('scan:start', async (event, targetPath) => {
  return scanner.scanPath(targetPath, (progress) => {
    mainWindow.webContents.send('scan:progress', progress);
  });
});

ipcMain.handle('scan:cancel', async () => {
  scanner.cancel();
  return true;
});

ipcMain.handle('quarantine:list', async () => {
  return quarantine.list();
});

ipcMain.handle('quarantine:file', async (event, filePath, reason) => {
  return quarantine.quarantineFile(filePath, reason);
});

ipcMain.handle('quarantine:restore', async (event, id) => {
  return quarantine.restore(id);
});

ipcMain.handle('quarantine:delete', async (event, id) => {
  return quarantine.deletePermanently(id);
});

ipcMain.handle('settings:get', async () => {
  return {
    vtApiKey: store.get('vtApiKey'),
    scheduleEnabled: store.get('scheduleEnabled'),
    scheduleIntervalHours: store.get('scheduleIntervalHours'),
    scheduleTargets: store.get('scheduleTargets')
  };
});

ipcMain.handle('settings:set', async (event, settings) => {
  if (typeof settings.vtApiKey === 'string') store.set('vtApiKey', settings.vtApiKey.trim());
  if (typeof settings.scheduleEnabled === 'boolean') store.set('scheduleEnabled', settings.scheduleEnabled);
  if (typeof settings.scheduleIntervalHours === 'number') store.set('scheduleIntervalHours', settings.scheduleIntervalHours);
  if (Array.isArray(settings.scheduleTargets)) store.set('scheduleTargets', settings.scheduleTargets);
  scheduler.reload();
  return true;
});

ipcMain.handle('shell:show-in-folder', async (event, filePath) => {
  shell.showItemInFolder(filePath);
});

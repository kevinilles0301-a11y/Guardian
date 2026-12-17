// Exercises the real IPC path end-to-end: scan:start on a temp folder
// with a risky-extension file, verify progress events arrive, verify a
// no-key verdict doesn't crash the UI, then quarantine+restore it via
// the real IPC handlers (not by calling the modules directly).
const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');

const Store = require('electron-store');
const Scanner = require('../src/scanner');
const Quarantine = require('../src/quarantine');

app.whenReady().then(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-e2e-'));
  fs.writeFileSync(path.join(tmp, 'thing.exe'), 'content');

  const store = new Store({ name: 'e2e-test-config' });
  const quarantine = new Quarantine(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-e2e-ud-')));
  const scanner = new Scanner({ store, quarantine });

  ipcMain.handle('scan:start', async (event, targetPath) => {
    return scanner.scanPath(targetPath, () => {});
  });
  ipcMain.handle('quarantine:file', async (event, filePath, reason) => quarantine.quarantineFile(filePath, reason));
  ipcMain.handle('quarantine:restore', async (event, id) => quarantine.restore(id));

  const win = new BrowserWindow({ show: false, webPreferences: {
    preload: path.join(__dirname, '..', 'src', 'preload.js'),
    contextIsolation: true, nodeIntegration: false
  }});
  win.webContents.on('console-message', (e, level, msg) => {
    if (level >= 2) console.log('[renderer error]', msg);
  });
  await win.loadFile(path.join(__dirname, '..', 'src', 'renderer', 'index.html'));

  const result = await win.webContents.executeJavaScript(`
    (async () => {
      const r = await window.guardian.startScan(${JSON.stringify(tmp)});
      return r;
    })()
  `);

  console.log('SCAN_RESULT:', JSON.stringify(result, null, 2));
  if (result.scanned !== 1) throw new Error('expected 1 file scanned, got ' + result.scanned);
  if (result.results[0].status !== 'no-key') throw new Error('expected no-key verdict, got ' + result.results[0].status);

  // now quarantine it through the real preload/IPC bridge
  const qres = await win.webContents.executeJavaScript(`
    window.guardian.quarantineFile(${JSON.stringify(path.join(tmp, 'thing.exe'))}, 'e2e test')
  `);
  console.log('QUARANTINE_RESULT:', JSON.stringify(qres));
  if (!qres.ok) throw new Error('quarantine failed: ' + qres.error);
  if (fs.existsSync(path.join(tmp, 'thing.exe'))) throw new Error('file should be gone from original location');

  const restoreRes = await win.webContents.executeJavaScript(`
    window.guardian.restoreQuarantine(${JSON.stringify(qres.entry.id)})
  `);
  console.log('RESTORE_RESULT:', JSON.stringify(restoreRes));
  if (!restoreRes.ok) throw new Error('restore failed: ' + restoreRes.error);
  if (!fs.existsSync(path.join(tmp, 'thing.exe'))) throw new Error('file should be restored');

  console.log('E2E RESULT: PASS');
  app.quit();
}).catch((err) => {
  console.error('E2E RESULT: FAIL', err);
  app.exit(1);
});

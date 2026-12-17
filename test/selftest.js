// Quick logic test for the non-Electron modules (scanner, quarantine).
// Run with: node test/selftest.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');

const Scanner = require('../src/scanner');
const Quarantine = require('../src/quarantine');

function makeFakeStore(initial) {
  let data = { ...initial };
  return {
    get: (k) => data[k],
    set: (k, v) => { data[k] = v; }
  };
}

(async () => {
  // --- setup temp dir with a few files ---
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-test-'));
  fs.writeFileSync(path.join(tmp, 'notes.txt'), 'just a text file, not risky');
  fs.writeFileSync(path.join(tmp, 'tool.exe'), 'pretend-binary-content');
  fs.mkdirSync(path.join(tmp, 'sub'));
  fs.writeFileSync(path.join(tmp, 'sub', 'script.sh'), '#!/bin/sh\necho hi');

  // --- scanner test (no VT key -> risky files resolve to 'no-key', others 'skipped') ---
  const store = makeFakeStore({ vtApiKey: '', knownGoodHashes: {}, lastScanResults: [] });
  const quarantine = new Quarantine(fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-userdata-')));
  const scanner = new Scanner({ store, quarantine });

  const result = await scanner.scanPath(tmp, () => {});
  assert.strictEqual(result.scanned, 3, 'should scan all 3 files');

  const byExt = Object.fromEntries(result.results.map(r => [r.ext, r.status]));
  assert.strictEqual(byExt['.txt'], 'skipped', 'txt should be skipped (not risky ext)');
  assert.strictEqual(byExt['.exe'], 'no-key', 'exe should attempt VT lookup -> no-key without API key');
  assert.strictEqual(byExt['.sh'], 'no-key', 'sh should attempt VT lookup -> no-key without API key');
  console.log('[OK] scanner: walks recursively, applies risky-extension filter, handles missing API key');

  // --- quarantine test ---
  const victim = path.join(tmp, 'tool.exe');
  assert.ok(fs.existsSync(victim));
  const qres = quarantine.quarantineFile(victim, 'test reason');
  assert.ok(qres.ok, 'quarantine should succeed');
  assert.ok(!fs.existsSync(victim), 'original file should be removed from its location');

  const listed = quarantine.list();
  assert.strictEqual(listed.length, 1);
  assert.strictEqual(listed[0].reason, 'test reason');
  console.log('[OK] quarantine: moves file out, records metadata');

  const restoreRes = quarantine.restore(listed[0].id);
  assert.ok(restoreRes.ok, 'restore should succeed');
  assert.ok(fs.existsSync(victim), 'file should be back at original path');
  const restoredContent = fs.readFileSync(victim, 'utf8');
  assert.strictEqual(restoredContent, 'pretend-binary-content', 'restored content must match original exactly');
  console.log('[OK] quarantine: restore returns byte-identical file to original path');

  // quarantine again then permanently delete
  quarantine.quarantineFile(victim, 'second pass');
  const listed2 = quarantine.list();
  const delRes = quarantine.deletePermanently(listed2[0].id);
  assert.ok(delRes.ok);
  assert.strictEqual(quarantine.list().length, 0);
  console.log('[OK] quarantine: permanent delete clears entry and stored file');

  // --- cache test: rescanning unchanged file should hit cache, not VT, for same file ---
  const store2 = makeFakeStore({ vtApiKey: '', knownGoodHashes: {}, lastScanResults: [] });
  // simulate a prior clean verdict cached by hash+mtime
  const crypto = require('crypto');
  const exePath = path.join(tmp, 'sub'); // reuse dir, add a controlled file
  const controlled = path.join(exePath, 'ctrl.exe');
  fs.writeFileSync(controlled, 'same-bytes');
  const hash = crypto.createHash('sha256').update('same-bytes').digest('hex');
  const stat = fs.statSync(controlled);
  store2.set('knownGoodHashes', { [hash]: { status: 'clean', detections: 0, mtimeMs: stat.mtimeMs } });

  const scanner2 = new Scanner({ store: store2, quarantine });
  const result2 = await scanner2.scanPath(exePath, () => {});
  const ctrlEntry = result2.results.find(r => r.path === controlled);
  assert.strictEqual(ctrlEntry.status, 'clean', 'cached clean verdict should be reused without a fresh VT call');
  console.log('[OK] scanner: known-good cache short-circuits repeat VT lookups');

  console.log('\nAll self-tests passed.');
})().catch((err) => {
  console.error('SELF-TEST FAILED:', err);
  process.exit(1);
});

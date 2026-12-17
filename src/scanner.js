const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const VTClient = require('./vtClient');

// Extensions worth spending a VirusTotal lookup on. Everything else is
// still hashed (cheap) but not queried, so a scan of a normal folder
// doesn't burn through the free API's ~4-requests/minute budget on
// photos, text files, etc.
const RISKY_EXTENSIONS = new Set([
  '.exe', '.dll', '.sys', '.scr', '.com', '.msi', '.msp', '.msc',
  '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh',
  '.jar', '.apk', '.app', '.pkg', '.dmg', '.sh', '.bin', '.run',
  '.dylib', '.so', '.deb', '.rpm', '.appimage'
]);

const SKIP_DIR_NAMES = new Set(['node_modules', '.git', '$Recycle.Bin', '.Trash', '.Trashes']);
const MAX_FILES_HARD_CAP = 20000; // sanity cap so one scan can't run forever

class Scanner {
  constructor({ store, quarantine }) {
    this.store = store;
    this.quarantine = quarantine;
    this.vt = new VTClient(() => this.store.get('vtApiKey'));
    this.cancelled = false;
  }

  cancel() {
    this.cancelled = true;
  }

  async scanPath(targetPath, onProgress) {
    this.cancelled = false;
    const files = [];
    this._walk(targetPath, files);

    const total = Math.min(files.length, MAX_FILES_HARD_CAP);
    const results = [];
    const knownGood = this.store.get('knownGoodHashes') || {};
    let scanned = 0;
    let flagged = 0;
    let vtChecked = 0;

    for (let i = 0; i < total; i++) {
      if (this.cancelled) break;
      const filePath = files[i];

      let stat;
      try {
        stat = fs.statSync(filePath);
      } catch {
        continue; // file vanished / permission error
      }

      let hash;
      try {
        hash = await this._hashFile(filePath);
      } catch {
        continue;
      }

      scanned++;
      const ext = path.extname(filePath).toLowerCase();
      const cacheKey = `${hash}`;
      const cached = knownGood[cacheKey];

      let verdict;
      if (cached && cached.mtimeMs === stat.mtimeMs) {
        verdict = { status: cached.status, detections: cached.detections || 0, fromCache: true };
      } else if (RISKY_EXTENSIONS.has(ext)) {
        const vtResult = await this.vt.lookup(hash);
        vtChecked++;
        verdict = { status: vtResult.status, detections: vtResult.detections || 0, name: vtResult.name, error: vtResult.error };
        if (vtResult.status === 'clean' || vtResult.status === 'unknown') {
          knownGood[cacheKey] = { status: vtResult.status, detections: 0, mtimeMs: stat.mtimeMs };
        }
      } else {
        verdict = { status: 'skipped', detections: 0 };
      }

      const entry = {
        path: filePath,
        size: stat.size,
        hash,
        ext,
        status: verdict.status,
        detections: verdict.detections,
        name: verdict.name || null,
        error: verdict.error || null
      };

      if (verdict.status === 'malicious' || verdict.status === 'suspicious') {
        flagged++;
      }

      results.push(entry);

      if (onProgress) {
        onProgress({
          scanned,
          total,
          vtChecked,
          flagged,
          currentFile: filePath
        });
      }
    }

    this.store.set('knownGoodHashes', knownGood);
    this.store.set('lastScanResults', results.filter(r => r.status === 'malicious' || r.status === 'suspicious'));

    return {
      cancelled: this.cancelled,
      scanned,
      total,
      flagged,
      vtChecked,
      results
    };
  }

  _walk(dir, acc) {
    if (acc.length >= MAX_FILES_HARD_CAP) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (acc.length >= MAX_FILES_HARD_CAP) return;
      if (SKIP_DIR_NAMES.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        this._walk(full, acc);
      } else if (entry.isFile()) {
        acc.push(full);
      }
    }
  }

  _hashFile(filePath) {
    return new Promise((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = fs.createReadStream(filePath);
      stream.on('data', (chunk) => hash.update(chunk));
      stream.on('end', () => resolve(hash.digest('hex')));
      stream.on('error', reject);
    });
  }
}

module.exports = Scanner;
